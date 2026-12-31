// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import okhttp3.OkHttpClient
import okhttp3.Request
import uniffi.send_crypto_ffi.buildApplicationPayloadPinJson
import uniffi.send_crypto_ffi.decodeDeterministicCborJson
import uniffi.send_crypto_ffi.encodeDeterministicCborJson
import uniffi.send_crypto_ffi.verifyApplicationPayloadPinJson
import uniffi.send_crypto_ffi.verifyPortalPointer
import uniffi.send_crypto_ffi.verifyProcedurePortal
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.Normalizer
import java.time.Instant
import java.util.Base64
import java.util.Locale

private const val PORTAL_SEND_HOST = "send.sorane.dev"
private const val DEFAULT_PORTAL_RELAY = "https://$PORTAL_SEND_HOST/api/delivery/v1"
private const val PORTAL_SCHEMA = "sorane.procedure.portal.v1"
private const val PORTAL_POINTER_SCHEMA = "sorane.procedure.portal.pointer.v1"
private const val PORTAL_POINTER_WELL_KNOWN_PATH = "/.well-known/sorane-portal.json"
private const val PORTAL_POINTER_MAX_BYTES = 64 * 1024
private const val MAX_DELEGATED_DEPARTMENTS = 16

private val PORTAL_ID_REGEX = Regex("^[A-Za-z0-9_-]{86}$")
private val SHA256_HEX_REGEX = Regex("^[a-f0-9]{64}$")
private val SAFE_ENTRY_ID_REGEX = Regex("^[a-z0-9][a-z0-9._-]{0,63}$")
private val PORTAL_SITE_REGEX = Regex(
    "^[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?(?::\\d{1,5})?(?:/[a-zA-Z0-9._-]+)*$",
    RegexOption.IGNORE_CASE,
)
private val MY_NUMBER_CLAIM_KEYS = setOf("individual_number", "my_number", "personal_number")

/** Canonical deep-link target for URL-scoped procedure portals (`/app/guide/#...`). */
sealed class ProcedurePortalLink {
    data class OnlinePortal(val id: String) : ProcedurePortalLink()
    data class SitePointer(val siteOrigin: String, val ownerKeyHash: String) : ProcedurePortalLink()
}

/** Parses only canonical `https://send.sorane.dev/app/guide/#...` links (fail-closed). */
fun procedurePortalLink(url: String): ProcedurePortalLink? = runCatching {
    val uri = URI(url.trim())
    if (uri.scheme != "https" || uri.rawAuthority != PORTAL_SEND_HOST ||
        uri.rawPath != "/app/guide/" || uri.rawQuery != null
    ) {
        return@runCatching null
    }
    val fragment = uri.rawFragment.orEmpty()
    if (fragment.isBlank()) return@runCatching null

    if (fragment.contains("site=") && fragment.contains("owner=")) {
        val params = fragment.split('&').mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx <= 0) return@mapNotNull null
            val key = URLDecoder.decode(part.substring(0, idx), StandardCharsets.UTF_8)
            val value = URLDecoder.decode(part.substring(idx + 1), StandardCharsets.UTF_8)
            key to value
        }.toMap()
        val rawSite = params["site"]?.trim().orEmpty()
        val owner = params["owner"]?.trim().orEmpty()
        if (!SHA256_HEX_REGEX.matches(owner)) return@runCatching null

        val normalizedSite = if (rawSite.startsWith("https://", ignoreCase = true)) {
            val siteUri = URI(rawSite)
            val host = siteUri.host?.lowercase(Locale.ROOT) ?: return@runCatching null
            if (siteUri.rawUserInfo != null || siteUri.rawQuery != null || siteUri.rawFragment != null) {
                return@runCatching null
            }
            if (!siteUri.rawPath.isNullOrEmpty() && siteUri.rawPath != "/") return@runCatching null
            if (isDisallowedPrivateHost(host)) return@runCatching null
            val authority = if (siteUri.port > 0) "$host:${siteUri.port}" else host
            "https://$authority"
        } else {
            if (!PORTAL_SITE_REGEX.matches(rawSite) || rawSite.contains("..") || rawSite.contains("//")) {
                return@runCatching null
            }
            val authority = rawSite.substringBefore('/')
            val host = authority.substringBefore(':').lowercase(Locale.ROOT)
            if (isDisallowedPrivateHost(host)) return@runCatching null
            "https://${rawSite.trimEnd('/')}"
        }
        return@runCatching ProcedurePortalLink.SitePointer(
            siteOrigin = normalizedSite,
            ownerKeyHash = owner,
        )
    }

    if (PORTAL_ID_REGEX.matches(fragment) && portalBase64Url(portalBase64UrlDecode(fragment)) == fragment) {
        return@runCatching ProcedurePortalLink.OnlinePortal(fragment)
    }
    null
}.getOrNull()

private fun isDisallowedPrivateHost(host: String): Boolean {
    if (host.isBlank() || host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0") {
        return true
    }
    if (host.endsWith(".local") || host.endsWith(".internal")) return true
    val ipv4 = host.split('.')
    if (ipv4.size == 4 && ipv4.all { it.toIntOrNull() in 0..255 }) {
        val a = ipv4[0].toInt()
        val b = ipv4[1].toInt()
        if (a == 10 || a == 127 || (a == 169 && b == 254) || (a == 192 && b == 168) || (a == 172 && b in 16..31)) {
            return true
        }
    }
    return false
}

data class PortalDepartmentDelegation(
    val departmentId: String,
    val departmentName: String,
    val departmentDid: String,
    val allowedProcedureIds: List<String>,
    val expiresAt: Long,
)

data class PortalFaqEntry(
    val id: String,
    val question: String,
    val answer: String,
    val category: String? = null,
    val keywords: List<String> = emptyList(),
    val relatedProcedureIds: List<String> = emptyList(),
)

data class PortalTriageQuestion(
    val id: String,
    val prompt: String,
    val type: String,
    val options: List<String> = emptyList(),
)

data class PortalFormRef(
    val kind: String,
    val value: String,
)

data class PortalProcedureEntry(
    val procedureId: String,
    val title: String,
    val summary: String,
    val departmentId: String? = null,
    val triggers: List<String> = emptyList(),
    val eligibilityJson: JsonElement? = null,
    val matchReason: String,
    val estimatedMinutes: Int? = null,
    val walletHints: List<String> = emptyList(),
    val formRef: PortalFormRef,
)

data class PortalFallbackGuidance(
    val outOfScopeMessage: String,
    val contactLabel: String? = null,
    val contactPhone: String? = null,
    val externalFaqUrl: String? = null,
)

data class PortalProcedureTarget(
    val signerDid: String,
    val departmentName: String,
    val departmentId: String? = null,
    val delegated: Boolean,
    val organizerCode: String,
    val expiresAt: Long,
)

enum class PortalEligibilityStatus {
    MATCHED,
    INELIGIBLE,
    NEEDS_INPUT,
}

data class PortalProcedureEvaluation(
    val procedure: PortalProcedureEntry,
    val status: PortalEligibilityStatus,
    val missingQuestionIds: List<String>,
    val triggerMatches: List<String>,
    val score: Double,
)

data class PortalConciergeReply(
    val faqHits: List<PortalFaqEntry>,
    val nextQuestions: List<PortalTriageQuestion>,
    val recommendations: List<PortalProcedureEvaluation>,
    val outOfScope: Boolean,
    val fallbackGuidance: PortalFallbackGuidance? = null,
)

data class OpenedSitePortal(
    val portal: OpenProcedurePortal,
    val seq: Long,
    val siteOrigin: String,
)

data class ResolvedPortalProcedure(
    val entry: PortalProcedureEntry,
    val target: PortalProcedureTarget,
    val form: OpenOnlineProcedure,
)

/** Verified URL-scoped procedure portal with closed-world FAQ search, Kleene triage, and delegation checks. */
class OpenProcedurePortal(
    val portalId: String,
    val version: String,
    val title: String,
    val organizerDid: String,
    val organizerName: String,
    val organizerCode: String,
    val welcomeMessage: String,
    val quickPrompts: List<String>,
    val faqs: List<PortalFaqEntry>,
    val triageQuestions: List<PortalTriageQuestion>,
    val procedures: List<PortalProcedureEntry>,
    val delegatedDepartments: List<PortalDepartmentDelegation>,
    val fallbackGuidance: PortalFallbackGuidance,
    val issuedAt: Long,
    val expiresAt: Long,
) {
    /** Closed-world search strictly over verified portal FAQs (never fabricates answers). */
    fun searchFaqs(query: String, limit: Int = 3): List<PortalFaqEntry> {
        val qNorm = normalizeJa(query)
        if (qNorm.isEmpty()) return emptyList()
        val qBigrams = charBigrams(qNorm)
        val scored = mutableListOf<Pair<PortalFaqEntry, Double>>()
        for (faq in faqs) {
            var score = 0.0
            score += scoreTextMatch(qNorm, qBigrams, faq.question, 3.0)
            score += scoreTextMatch(qNorm, qBigrams, faq.answer, 1.4)
            if (faq.keywords.isNotEmpty()) {
                for (kw in faq.keywords) {
                    val kwNorm = normalizeJa(kw)
                    if (kwNorm.isNotEmpty() && (qNorm.contains(kwNorm) || kwNorm.contains(qNorm))) {
                        score += 4.0
                    }
                }
                score += scoreTextMatch(qNorm, qBigrams, faq.keywords.joinToString(" "), 2.2)
            }
            faq.category?.let { score += scoreTextMatch(qNorm, qBigrams, it, 1.2) }
            if (score >= 1.6) scored.add(faq to score)
        }
        return scored.sortedByDescending { it.second }.take(limit).map { it.first }
    }

    /** 3-valued Kleene deterministic eligibility evaluation. */
    fun evaluateEligibility(
        condition: JsonElement?,
        triageAnswers: Map<String, JsonElement>,
    ): PortalEligibilityStatus {
        if (condition == null) return PortalEligibilityStatus.MATCHED
        val obj = condition as? JsonObject ?: return PortalEligibilityStatus.INELIGIBLE
        obj["all"]?.let { allEl ->
            val arr = allEl as? JsonArray ?: return PortalEligibilityStatus.INELIGIBLE
            var hasNeedsInput = false
            for (sub in arr) {
                when (evaluateEligibility(sub, triageAnswers)) {
                    PortalEligibilityStatus.INELIGIBLE -> return PortalEligibilityStatus.INELIGIBLE
                    PortalEligibilityStatus.NEEDS_INPUT -> hasNeedsInput = true
                    PortalEligibilityStatus.MATCHED -> Unit
                }
            }
            return if (hasNeedsInput) PortalEligibilityStatus.NEEDS_INPUT else PortalEligibilityStatus.MATCHED
        }
        obj["any"]?.let { anyEl ->
            val arr = anyEl as? JsonArray ?: return PortalEligibilityStatus.INELIGIBLE
            var hasNeedsInput = false
            for (sub in arr) {
                when (evaluateEligibility(sub, triageAnswers)) {
                    PortalEligibilityStatus.MATCHED -> return PortalEligibilityStatus.MATCHED
                    PortalEligibilityStatus.NEEDS_INPUT -> hasNeedsInput = true
                    PortalEligibilityStatus.INELIGIBLE -> Unit
                }
            }
            return if (hasNeedsInput) PortalEligibilityStatus.NEEDS_INPUT else PortalEligibilityStatus.INELIGIBLE
        }
        obj["not"]?.let { notEl ->
            return when (evaluateEligibility(notEl, triageAnswers)) {
                PortalEligibilityStatus.MATCHED -> PortalEligibilityStatus.INELIGIBLE
                PortalEligibilityStatus.INELIGIBLE -> PortalEligibilityStatus.MATCHED
                PortalEligibilityStatus.NEEDS_INPUT -> PortalEligibilityStatus.NEEDS_INPUT
            }
        }
        val questionId = (obj["question"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: return PortalEligibilityStatus.INELIGIBLE
        val actual = triageAnswers[questionId]
        if (actual == null || isBlankAnswer(actual)) return PortalEligibilityStatus.NEEDS_INPUT

        obj["equals"]?.let { expected ->
            if (actual is JsonArray) {
                val expectedStr = expected.asScalarString() ?: return PortalEligibilityStatus.INELIGIBLE
                return if (actual.any { it.asScalarString() == expectedStr }) {
                    PortalEligibilityStatus.MATCHED
                } else {
                    PortalEligibilityStatus.INELIGIBLE
                }
            }
            return if (actual == expected) {
                PortalEligibilityStatus.MATCHED
            } else {
                PortalEligibilityStatus.INELIGIBLE
            }
        }
        obj["in"]?.let { inEl ->
            val allowed = (inEl as? JsonArray)?.mapNotNull { it.asScalarString() }?.toSet()
                ?: return PortalEligibilityStatus.INELIGIBLE
            if (actual is JsonArray) {
                return if (actual.any { it.asScalarString() in allowed }) {
                    PortalEligibilityStatus.MATCHED
                } else {
                    PortalEligibilityStatus.INELIGIBLE
                }
            }
            return if (actual.asScalarString() in allowed) {
                PortalEligibilityStatus.MATCHED
            } else {
                PortalEligibilityStatus.INELIGIBLE
            }
        }
        return PortalEligibilityStatus.INELIGIBLE
    }

    /** Lists unanswered triage question IDs referenced by `condition` in deterministic traversal order. */
    fun collectMissingQuestions(
        condition: JsonElement?,
        triageAnswers: Map<String, JsonElement>,
    ): List<String> {
        val out = linkedSetOf<String>()
        fun visit(node: JsonElement?) {
            val obj = node as? JsonObject ?: return
            (obj["all"] as? JsonArray)?.forEach(::visit)
            (obj["any"] as? JsonArray)?.forEach(::visit)
            obj["not"]?.let(::visit)
            val qid = (obj["question"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return
            val actual = triageAnswers[qid]
            if (actual == null || isBlankAnswer(actual)) out.add(qid)
        }
        visit(condition)
        return out.toList()
    }

    /** Runs one closed-world consultation / triage turn strictly inside this verified portal. */
    fun runConciergeTurn(
        query: String,
        triageAnswers: Map<String, JsonElement> = emptyMap(),
    ): PortalConciergeReply {
        val trimmed = query.trim()
        val faqHits = if (trimmed.isNotEmpty()) searchFaqs(trimmed, 3) else emptyList()
        val qNorm = normalizeJa(trimmed)
        val qBigrams = charBigrams(qNorm)
        val evaluations = procedures.map { proc ->
            val status = evaluateEligibility(proc.eligibilityJson, triageAnswers)
            val missing = collectMissingQuestions(proc.eligibilityJson, triageAnswers)
            val matchedTriggers = mutableListOf<String>()
            var triggerScore = 0.0
            if (qNorm.isNotEmpty()) {
                for (tr in proc.triggers) {
                    val trNorm = normalizeJa(tr)
                    if (trNorm.isNotEmpty() && (qNorm.contains(trNorm) || trNorm.contains(qNorm))) {
                        matchedTriggers.add(tr)
                        triggerScore += 3.5
                    }
                }
                val titleScore = scoreTextMatch(qNorm, qBigrams, proc.title, 2.0)
                if (titleScore >= 2.0) triggerScore += titleScore
            }
            val weight = when (status) {
                PortalEligibilityStatus.MATCHED -> 100.0
                PortalEligibilityStatus.NEEDS_INPUT -> 50.0
                PortalEligibilityStatus.INELIGIBLE -> 0.0
            }
            PortalProcedureEvaluation(
                procedure = proc,
                status = status,
                missingQuestionIds = missing,
                triggerMatches = matchedTriggers.distinct(),
                score = weight + triggerScore,
            )
        }.sortedByDescending { it.score }

        val hasTriggerHit = evaluations.any { it.triggerMatches.isNotEmpty() }
        val hasTriageProgress = triageAnswers.values.any { !isBlankAnswer(it) }
        val outOfScope = trimmed.isNotEmpty() && faqHits.isEmpty() && !hasTriggerHit && !hasTriageProgress

        val qById = triageQuestions.associateBy { it.id }
        val nextQuestionIds = linkedSetOf<String>()
        if (!outOfScope) {
            val faqRelated = faqHits.flatMap { it.relatedProcedureIds }.toSet()
            val prioritized = evaluations.filter { ev ->
                ev.status == PortalEligibilityStatus.NEEDS_INPUT &&
                    (trimmed.isEmpty() || ev.triggerMatches.isNotEmpty() || ev.procedure.procedureId in faqRelated)
            }
            val source = prioritized.ifEmpty { evaluations.filter { it.status == PortalEligibilityStatus.NEEDS_INPUT } }
            for (ev in source) nextQuestionIds.addAll(ev.missingQuestionIds)
        }
        val nextQuestions = nextQuestionIds.mapNotNull { qById[it] }.take(2)

        val recommendations = if (outOfScope) {
            emptyList()
        } else {
            evaluations.filter { ev ->
                ev.status == PortalEligibilityStatus.MATCHED ||
                    (ev.status == PortalEligibilityStatus.NEEDS_INPUT && ev.triggerMatches.isNotEmpty())
            }
        }
        return PortalConciergeReply(
            faqHits = faqHits,
            nextQuestions = nextQuestions,
            recommendations = recommendations,
            outOfScope = outOfScope,
            fallbackGuidance = if (outOfScope) fallbackGuidance else null,
        )
    }

    /**
     * Resolves the authoritative expected signer DID for a procedure entry (fail-closed):
     * - Undelegated procedures require `organizerDid`.
     * - Delegated procedures require an explicit, non-expired delegation authorizing `procedureId`.
     */
    fun expectedSignerForProcedure(
        procedureId: String,
        nowSec: Long = Instant.now().epochSecond,
    ): PortalProcedureTarget {
        require(nowSec <= expiresAt) { "手続きポータルの有効期限が切れています。" }
        val entry = procedures.find { it.procedureId == procedureId }
            ?: throw IllegalArgumentException("ポータルに手続きが含まれていません: $procedureId")
        val depId = entry.departmentId
        if (depId == null) {
            return PortalProcedureTarget(
                signerDid = organizerDid,
                departmentName = organizerName,
                departmentId = null,
                delegated = false,
                organizerCode = organizerCode,
                expiresAt = expiresAt,
            )
        }
        val dep = delegatedDepartments.find { it.departmentId == depId }
            ?: throw IllegalArgumentException("未定義の委任先担当課です: $depId")
        require(procedureId in dep.allowedProcedureIds) {
            "担当課 ${dep.departmentId} には手続き $procedureId の委任がありません。"
        }
        require(dep.expiresAt <= expiresAt) { "委任先の有効期限がポータル有効期限を超えています。" }
        require(nowSec <= dep.expiresAt) { "担当課 ${dep.departmentId} の委任期限が切れています。" }
        val depHash = SendIdentity.keyHashFromDid(dep.departmentDid)
        return PortalProcedureTarget(
            signerDid = dep.departmentDid,
            departmentName = dep.departmentName,
            departmentId = dep.departmentId,
            delegated = true,
            organizerCode = formatOrganizerCode(depHash),
            expiresAt = dep.expiresAt,
        )
    }

    companion object {
        /** Validates and constructs an [OpenProcedurePortal] from already signature-verified JSON payload. */
        fun fromVerifiedJson(
            payloadJson: String,
            expectedOrganizerDid: String,
            nowSec: Long = Instant.now().epochSecond,
        ): OpenProcedurePortal {
            val obj = Json.parseToJsonElement(payloadJson).jsonObject
            require(obj.reqString("schema") == PORTAL_SCHEMA) { "未対応のポータル形式です。" }
            val organizerDid = obj.reqString("organizer_did")
            require(organizerDid.startsWith("did:jwk:") && organizerDid == expectedOrganizerDid) {
                "ポータルの発行者 DID が一致しません。"
            }
            val issuedAt = obj.getValue("issued_at").jsonPrimitive.long
            val expiresAt = obj.getValue("expires_at").jsonPrimitive.long
            require(issuedAt > 0 && expiresAt > issuedAt) { "ポータルの有効期間が不正です。" }
            require(nowSec < expiresAt) { "手続きポータルの有効期限が切れています。" }

            val faqs = obj.getValue("faqs").jsonArray.map { el ->
                val f = el.jsonObject
                PortalFaqEntry(
                    id = f.reqString("id"),
                    question = f.reqString("question"),
                    answer = f.reqString("answer"),
                    category = f["category"]?.jsonPrimitive?.content,
                    keywords = f["keywords"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
                    relatedProcedureIds = f["related_procedure_ids"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
                )
            }
            require(faqs.size in 1..64) { "faqs must contain 1 to 64 entries" }

            val triageQuestions = obj["triage_questions"]?.jsonArray?.map { el ->
                val q = el.jsonObject
                PortalTriageQuestion(
                    id = q.reqString("id"),
                    prompt = q.reqString("prompt"),
                    type = q.reqString("type"),
                    options = q["options"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
                )
            }.orEmpty()

            val procedures = obj.getValue("procedures").jsonArray.map { el ->
                val p = el.jsonObject
                val refObj = p.getValue("form_ref").jsonObject
                val kind = refObj.reqString("kind")
                require(kind == "online_form_id" || kind == "inline_spot_v2") { "未対応のフォーム参照形式です。" }
                PortalProcedureEntry(
                    procedureId = p.reqString("procedure_id").also {
                        require(SAFE_ENTRY_ID_REGEX.matches(it)) { "Invalid procedure_id: $it" }
                    },
                    title = p.reqString("title"),
                    summary = p.reqString("summary"),
                    departmentId = p["department_id"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() },
                    triggers = p["triggers"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
                    eligibilityJson = p["eligibility"],
                    matchReason = p.reqString("match_reason"),
                    estimatedMinutes = p["estimated_minutes"]?.jsonPrimitive?.content?.toIntOrNull(),
                    walletHints = p["wallet_hints"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
                    formRef = PortalFormRef(kind = kind, value = refObj.reqString("value")),
                )
            }
            require(procedures.isNotEmpty() && procedures.map { it.procedureId }.distinct().size == procedures.size) {
                "procedures must be non-empty with unique procedure_id values"
            }
            val procIds = procedures.map { it.procedureId }.toSet()

            val depArr = obj["delegated_departments"]?.jsonArray.orEmpty()
            require(depArr.size <= MAX_DELEGATED_DEPARTMENTS) {
                "delegated_departments exceeds maximum ($MAX_DELEGATED_DEPARTMENTS)"
            }
            val seenDepIds = mutableSetOf<String>()
            val delegatedDepartments = depArr.map { el ->
                val d = el.jsonObject
                val depId = d.reqString("department_id")
                require(SAFE_ENTRY_ID_REGEX.matches(depId) && seenDepIds.add(depId)) {
                    "Invalid or duplicate department_id: $depId"
                }
                val depDid = d.reqString("department_did")
                require(depDid.startsWith("did:jwk:")) { "department_did must be did:jwk" }
                val allowed = d.getValue("allowed_procedure_ids").jsonArray.map { it.jsonPrimitive.content }
                require(allowed.isNotEmpty() && allowed.distinct().size == allowed.size && allowed.all { it in procIds }) {
                    "delegated department $depId has invalid allowed_procedure_ids"
                }
                val depExpiresAt = d.getValue("expires_at").jsonPrimitive.long
                require(depExpiresAt > issuedAt && depExpiresAt <= expiresAt) {
                    "delegated department $depId expires_at must satisfy issued_at < expires_at <= portal.expires_at"
                }
                PortalDepartmentDelegation(
                    departmentId = depId,
                    departmentName = d.reqString("department_name"),
                    departmentDid = depDid,
                    allowedProcedureIds = allowed,
                    expiresAt = depExpiresAt,
                )
            }
            val depById = delegatedDepartments.associateBy { it.departmentId }
            val organizerOwnerHash = SendIdentity.keyHashFromDid(organizerDid)
            for (proc in procedures) {
                val expectedOwnerHash = if (proc.departmentId != null) {
                    val dep = depById[proc.departmentId]
                        ?: throw IllegalArgumentException("procedure ${proc.procedureId} references unknown delegated department: ${proc.departmentId}")
                    require(proc.procedureId in dep.allowedProcedureIds) {
                        "delegated department ${dep.departmentId} is not authorized for procedure ${proc.procedureId}"
                    }
                    SendIdentity.keyHashFromDid(dep.departmentDid)
                } else {
                    organizerOwnerHash
                }
                if (proc.formRef.kind == "online_form_id") {
                    val refOwner = parseOnlineFormOwnerHash(proc.formRef.value)
                    require(refOwner == expectedOwnerHash) {
                        "procedure ${proc.procedureId} form_ref owner mismatch"
                    }
                }
            }

            val fb = obj.getValue("fallback_guidance").jsonObject
            val fallback = PortalFallbackGuidance(
                outOfScopeMessage = fb.reqString("out_of_scope_message"),
                contactLabel = fb["contact_label"]?.jsonPrimitive?.content,
                contactPhone = fb["contact_phone"]?.jsonPrimitive?.content,
                externalFaqUrl = fb["external_faq_url"]?.jsonPrimitive?.content,
            )

            return OpenProcedurePortal(
                portalId = obj.reqString("portal_id"),
                version = obj.reqString("version"),
                title = obj.reqString("title"),
                organizerDid = organizerDid,
                organizerName = obj.reqString("organizer_name"),
                organizerCode = formatOrganizerCode(organizerOwnerHash),
                welcomeMessage = obj.reqString("welcome_message"),
                quickPrompts = obj.getValue("quick_prompts").jsonArray.map { it.jsonPrimitive.content },
                faqs = faqs,
                triageQuestions = triageQuestions,
                procedures = procedures,
                delegatedDepartments = delegatedDepartments,
                fallbackGuidance = fallback,
                issuedAt = issuedAt,
                expiresAt = expiresAt,
            )
        }
    }
}

/** Client for fetching, cryptographically verifying, and resolving URL-scoped procedure portals. */
class ProcedurePortalClient(
    httpClient: OkHttpClient = OkHttpClient(),
    private val relayBase: String = DEFAULT_PORTAL_RELAY,
) {
    private val baseUrl = relayBase.trimEnd('/')
    private val http = httpClient.newBuilder().followRedirects(false).followSslRedirects(false).build()
    private val formClient = OnlineProcedureClient(http, baseUrl)

    suspend fun open(
        id: String,
        nowSec: Long = Instant.now().epochSecond,
    ): OpenProcedurePortal = withContext(Dispatchers.IO) {
        require(PORTAL_ID_REGEX.matches(id) && portalBase64Url(portalBase64UrlDecode(id)) == id) {
            "不正なポータル ID です。"
        }
        val link = portalBase64UrlDecode(id)
        val owner = link.copyOfRange(0, 32).toPortalHex()
        val record = requestJson(Request.Builder().url("$baseUrl/forms/$id").build(), 70 * 1024)
        val did = record.reqString("did")
        val token = record.reqString("token")
        require(token.length <= 64 * 1024 && token.toByteArray(StandardCharsets.UTF_8).portalSha256()
            .contentEquals(link.copyOfRange(32, 64))) {
            "ポータルのハッシュ検証に失敗しました。"
        }
        require(SendIdentity.keyHashFromDid(did) == owner) {
            "ポータル発行者 DID がリンクの owner と一致しません。"
        }
        val payloadJson = verifyProcedurePortal(token, did)
        OpenProcedurePortal.fromVerifiedJson(payloadJson, did, nowSec)
    }

    suspend fun openFromSite(
        siteOrigin: String,
        ownerKeyHash: String,
        minSeq: Long = 0L,
        nowSec: Long = Instant.now().epochSecond,
        allowLocalHttp: Boolean = false,
    ): OpenedSitePortal = withContext(Dispatchers.IO) {
        require(SHA256_HEX_REGEX.matches(ownerKeyHash)) { "不正な owner ハッシュです。" }
        val normalizedOrigin = validateSiteOrigin(siteOrigin, allowLocalHttp)
        val pointerUrl = "$normalizedOrigin$PORTAL_POINTER_WELL_KNOWN_PATH"
        val pointerJson = requestJson(Request.Builder().url(pointerUrl).build(), PORTAL_POINTER_MAX_BYTES)
        require(pointerJson.reqString("schema") == PORTAL_POINTER_SCHEMA) {
            "未対応のポータルポインタ形式です。"
        }
        val organizerDid = pointerJson.reqString("organizer_did")
        require(organizerDid.startsWith("did:jwk:") && SendIdentity.keyHashFromDid(organizerDid) == ownerKeyHash) {
            "ポータルポインタの発行者 DID が owner と一致しません。"
        }
        val seq = pointerJson.getValue("seq").jsonPrimitive.long
        require(seq >= 1L) { "ポータルポインタの seq が不正です。" }
        require(seq >= minSeq) { "ポータルの世代番号（seq）が前回より巻き戻っているため拒否しました。" }
        val portalId = pointerJson.reqString("portal_id")
        require(parseOnlineFormOwnerHash(portalId) == ownerKeyHash) {
            "ポータルポインタの portal_id owner が一致しません。"
        }
        pointerJson["expires_at"]?.jsonPrimitive?.long?.let { exp ->
            require(exp > nowSec) { "ポータルポインタの有効期限が切れています。" }
        }
        val proof = pointerJson.reqString("proof")
        val verifiedPayload = verifyPortalPointer("sorane-portal-ptr:$proof", organizerDid)
        val signedObj = Json.parseToJsonElement(verifiedPayload).jsonObject
        val unsignedOuter = JsonObject(pointerJson.filterKeys { it != "proof" })
        require(canonicalJsonString(signedObj) == canonicalJsonString(unsignedOuter)) {
            "ポータルポインタの署名対象データが一致しません。"
        }

        val portal = open(portalId, nowSec)
        require(portal.organizerDid == organizerDid) {
            "取得したポータルの発行者 DID がポインタと一致しません。"
        }
        OpenedSitePortal(portal = portal, seq = seq, siteOrigin = normalizedOrigin)
    }

    suspend fun resolveProcedureForm(
        portal: OpenProcedurePortal,
        procedureId: String,
        nowSec: Long = Instant.now().epochSecond,
    ): ResolvedPortalProcedure {
        val entry = portal.procedures.find { it.procedureId == procedureId }
            ?: throw IllegalArgumentException("ポータルに手続きが含まれていません: $procedureId")
        val target = portal.expectedSignerForProcedure(procedureId, nowSec)
        val expectedOwnerHash = SendIdentity.keyHashFromDid(target.signerDid)
        val form = when (entry.formRef.kind) {
            "online_form_id" -> formClient.open(entry.formRef.value, expectedOwnerHash)
            "inline_spot_v2" -> formClient.openInline(entry.formRef.value, target.signerDid)
            else -> throw IllegalArgumentException("未対応のフォーム参照形式です: ${entry.formRef.kind}")
        }
        return ResolvedPortalProcedure(entry = entry, target = target, form = form)
    }

    private fun validateSiteOrigin(raw: String, allowLocalHttp: Boolean): String {
        val trimmed = raw.trim().trimEnd('/')
        val uri = URI(trimmed)
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: throw IllegalArgumentException("Invalid site URL")
        val host = uri.host?.lowercase(Locale.ROOT) ?: throw IllegalArgumentException("Invalid site host")
        require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null) {
            "Site origin must not contain userinfo, query, or fragment"
        }
        val isLocal = host == "localhost" || host == "127.0.0.1" || host == "::1"
        if (scheme == "http") {
            require(allowLocalHttp && isLocal) { "HTTP is disallowed for portal pointers" }
        } else {
            require(scheme == "https") { "Portal pointer must use HTTPS" }
            require(!isDisallowedPrivateHost(host)) { "Private host is disallowed for portal pointers" }
        }
        return trimmed
    }

    private fun requestJson(request: Request, limit: Int): JsonObject =
        http.newCall(request).execute().use { result ->
            require(result.isSuccessful) { "窓口ポータルに接続できませんでした（HTTP ${result.code}）。" }
            val source = requireNotNull(result.body).source()
            require(!source.request((limit + 1).toLong())) { "応答サイズが上限を超えています。" }
            Json.parseToJsonElement(source.readUtf8()).jsonObject
        }
}

/** Strict Wallet/NFC claim mapping helper that NEVER releases My Number / Individual Number claims. */
object WalletClaimMapping {
    val SAFE_CLAIM_KEYS = setOf(
        "name",
        "full_name",
        "date_of_birth",
        "birth_date",
        "birthdate",
        "address",
        "resident_address",
        "pre_disaster_address",
        "sex",
        "gender",
    )

    fun isSafeClaim(claimKey: String): Boolean {
        val key = claimKey.trim().lowercase(Locale.ROOT)
        return key !in MY_NUMBER_CLAIM_KEYS && key in SAFE_CLAIM_KEYS
    }

    fun extractSafeWalletClaim(
        claimKey: String,
        name: String? = null,
        dateOfBirth: String? = null,
        address: String? = null,
        sex: String? = null,
    ): String? {
        val key = claimKey.trim().lowercase(Locale.ROOT)
        if (key in MY_NUMBER_CLAIM_KEYS) return null
        val value = when (key) {
            "name", "full_name" -> name
            "date_of_birth", "birth_date", "birthdate" -> dateOfBirth
            "address", "resident_address", "pre_disaster_address" -> address
            "sex", "gender" -> sex
            else -> null
        }
        return value?.trim()?.takeIf { it.isNotEmpty() }
    }
}

/** RFC 8949 §4.2 deterministic CBOR bridge backed by Rust `send-crypto-ffi`. */
object DeterministicCbor {
    fun encodeJson(json: String): ByteArray = encodeDeterministicCborJson(json)
    fun decodeToJson(bytes: ByteArray): String = decodeDeterministicCborJson(bytes)
    fun buildApplicationPayloadPin(
        formJson: String,
        answersJson: String,
        entryId: String,
        nowSec: Long,
    ): String = buildApplicationPayloadPinJson(formJson, answersJson, entryId, nowSec.toULong())
    fun verifyApplicationPayloadPin(formJson: String, pinJson: String): String =
        verifyApplicationPayloadPinJson(formJson, pinJson)
}

internal fun parseOnlineFormOwnerHash(id: String): String? = runCatching {
    if (!PORTAL_ID_REGEX.matches(id)) return@runCatching null
    val bytes = portalBase64UrlDecode(id)
    if (bytes.size != 64 || portalBase64Url(bytes) != id) return@runCatching null
    bytes.copyOfRange(0, 32).toPortalHex()
}.getOrNull()

internal fun formatOrganizerCode(ownerHash: String): String =
    "${ownerHash.take(8)}-${ownerHash.substring(8, 16)}".uppercase(Locale.ROOT)

private fun normalizeJa(text: String): String =
    Normalizer.normalize(text, Normalizer.Form.NFKC)
        .lowercase(Locale.ROOT)
        .replace(Regex("[\\s、。!?！？：:,]+"), " ")
        .trim()

private fun charBigrams(text: String): Set<String> {
    val compact = text.replace(" ", "")
    if (compact.length < 2) return emptySet()
    val out = HashSet<String>(compact.length)
    for (i in 0 until compact.length - 1) out.add(compact.substring(i, i + 2))
    return out
}

private fun scoreTextMatch(qNorm: String, qBigrams: Set<String>, text: String, weight: Double): Double {
    val tNorm = normalizeJa(text)
    if (tNorm.isEmpty()) return 0.0
    var score = 0.0
    if (tNorm.contains(qNorm)) score += weight * 3.0
    if (qBigrams.isNotEmpty()) {
        val tBigrams = charBigrams(tNorm)
        val overlap = qBigrams.count { it in tBigrams }
        if (overlap > 0) score += weight * (overlap.toDouble() / qBigrams.size.toDouble()) * 2.2
    }
    return score
}

private fun isBlankAnswer(el: JsonElement): Boolean = when (el) {
    is JsonArray -> el.isEmpty()
    is JsonPrimitive -> el.isString && el.content.isBlank()
    else -> false
}

private fun JsonElement.asScalarString(): String? =
    (this as? JsonPrimitive)?.content

private fun canonicalJsonString(el: JsonElement): String = when (el) {
    is JsonObject -> el.entries.sortedBy { it.key }.joinToString(prefix = "{", postfix = "}", separator = ",") { (k, v) ->
        "${JsonPrimitive(k)}:${canonicalJsonString(v)}"
    }
    is JsonArray -> el.joinToString(prefix = "[", postfix = "]", separator = ",") { canonicalJsonString(it) }
    else -> el.toString()
}

private fun JsonObject.reqString(key: String): String =
    getValue(key).jsonPrimitive.also { require(it.isString) { "$key must be string" } }.content

private fun ByteArray.portalSha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(this)
private fun ByteArray.toPortalHex(): String = joinToString("") { "%02x".format(it) }
private fun portalBase64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
private fun portalBase64UrlDecode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)
