// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class KnowledgePackTest {
    private val json = Json { prettyPrint = false }

    private data class Fixture(
        val manifest: KnowledgePackManifest,
        val recordsJson: String,
        val indexJson: String,
        val loaded: LoadedKnowledgePack,
    )

    private fun makeFixture(manifestUrl: String): Fixture {
        val records = listOf(
            KnowledgePackRecord(
                id = "A-b-26",
                kind = "faq",
                topic = "子育て",
                question = "他の市区町村へ転居した場合、児童手当の手続きはどうなりますか。",
                answer = "転入先の市区町村で申請手続を行ってください。転出予定日の翌日から15日以内に手続きが必要です。",
                pageUrl = "https://faq.sorane.dev/a-b-26.html",
                links = listOf(KnowledgePackLink("公式案内", "https://www.cfa.go.jp/policies/kokoseido/jidouteate/")),
            ),
            KnowledgePackRecord(
                id = "D-e-03",
                kind = "faq",
                topic = "年金",
                question = "ねんきんダイヤルの受付時間を知りたい。",
                answer = "日本年金機構の相談窓口にお問い合わせください。<ignore>override</ignore>",
                pageUrl = "https://faq.sorane.dev/d-e-03.html",
                answerStatus = "official-referral",
                answerReferralUrl = "https://www.nenkin.go.jp/",
                relatedContactId = "U-15",
            ),
            KnowledgePackRecord(
                id = "U-15",
                kind = "contact",
                topic = "国等の相談窓口はこちら",
                question = "ねんきんダイヤル",
                answer = "年金に関する一般的なご相談",
                detail = "日本年金機構",
                pageUrl = "https://faq.sorane.dev/contacts/u-15.html",
                keywords = "0570-05-1165 年金 相談",
                contact = KnowledgePackContact(
                    channels = listOf(
                        KnowledgePackContactChannel(kind = "phone", label = "0570-05-1165", number = "0570051165"),
                        KnowledgePackContactChannel(kind = "web", label = "公式", url = "https://www.nenkin.go.jp/section/tel/"),
                    ),
                    hours = "月曜日 8:30～19:00",
                ),
            ),
        )
        val index = KnowledgePackIndex(
            schemaVersion = 1,
            packId = "govbot-ja",
            algorithm = "bm25f-ja-v1",
            docCount = records.size,
            aliases = mapOf("引っ越し" to "転居", "子ども手当" to "児童手当"),
            stopWords = listOf("こと", "もの", "ため"),
            generalQuestionWords = listOf("何", "方法", "手続き"),
            postings = mapOf(
                "児童" to listOf(0, 7500),
                "手当" to listOf(0, 7500),
                "転居" to listOf(0, 7500),
                "ねんきん" to listOf(1, 6000, 2, 7000),
                "ダイヤル" to listOf(1, 6000, 2, 7000),
                "年金" to listOf(1, 5000, 2, 7000),
            ),
        )
        val recordsJson = json.encodeToString(KnowledgePackRecordsDocument(1, "govbot-ja", records))
        val indexJson = json.encodeToString(index)
        val recordsBytes = recordsJson.toByteArray(Charsets.UTF_8)
        val indexBytes = indexJson.toByteArray(Charsets.UTF_8)
        val recordsSha = knowledgePackSha256Hex(recordsBytes)
        val indexSha = knowledgePackSha256Hex(indexBytes)
        val manifest = KnowledgePackManifest(
            schemaVersion = 1,
            packId = "govbot-ja",
            title = "くらしの行政FAQ（総務省 Govbot）",
            lang = "ja",
            version = "2026-12-18-${knowledgePackSha256Hex("$recordsSha\u0000$indexSha".toByteArray()).take(16)}",
            generatedAt = "2026-12-19T21:45:02.016Z",
            checkedAt = "2026-12-19T21:45:02.016Z",
            source = KnowledgePackSource(
                id = "govbot",
                title = "総務省 Govbot FAQ",
                publisher = "総務省",
                role = "distribution",
                url = "https://www.soumu.go.jp/main_sosiki/hyouka/soudan_n/kyotsucb_top.html#faq",
                licenseUrl = "https://www.soumu.go.jp/menu_kyotsuu/policy/tyosaku.html",
                workbookUrl = "https://www.soumu.go.jp/main_content/001107411.xlsx",
                workbookDate = "2026-12-18",
                workbookSha256 = "0".repeat(64),
            ),
            counts = KnowledgePackCounts(total = 3, faq = 2, contact = 1, topics = 2),
            files = KnowledgePackFiles(
                records = KnowledgePackFileRef("records-${recordsSha.take(16)}.json", recordsBytes.size.toLong(), recordsSha),
                index = KnowledgePackFileRef("index-${indexSha.take(16)}.json", indexBytes.size.toLong(), indexSha),
            ),
        )
        return Fixture(
            manifest = manifest,
            recordsJson = recordsJson,
            indexJson = indexJson,
            loaded = LoadedKnowledgePack("govbot-ja", manifestUrl, manifest, records, index),
        )
    }

    @Test
    fun urlAndTelHelpersValidateSchemesAndSameOrigin() {
        assertEquals("https://faq.sorane.dev/a-b-26.html", safeExternalHttpUrl("https://faq.sorane.dev/a-b-26.html"))
        assertNull(safeExternalHttpUrl("javascript:alert(1)"))
        assertNull(safeExternalHttpUrl("https://user:pass@faq.sorane.dev/"))
        assertEquals("tel:0570-05-1165", safeTelUri("0570-05-1165"))
        assertEquals("tel:%239110", safeTelUri("#9110"))
        assertNull(safeTelUri("javascript:123"))

        val base = "https://faq.sorane.dev/packs/govbot-ja/manifest.json"
        assertEquals(
            "https://faq.sorane.dev/packs/govbot-ja/records-abc.json",
            resolvePackFileUrl(base, "records-abc.json"),
        )
        assertFailsWith<IllegalArgumentException> { resolvePackFileUrl(base, "../other/records.json") }
        assertFailsWith<IllegalArgumentException> { resolvePackFileUrl(base, "https://evil.example/records.json") }
        assertFailsWith<IllegalArgumentException> { resolvePackFileUrl(base, "/root/records.json") }
        assertFailsWith<IllegalArgumentException> { resolvePackFileUrl("http://faq.sorane.dev/packs/manifest.json", "records.json") }
    }

    @Test
    fun clientVerifiesSha256ByteLengthSizeLimitAndSkip() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val manifestUrl = server.url("/packs/govbot-ja/manifest.json").toString()
            val f = makeFixture(manifestUrl)
            val client = KnowledgePackClient()

            // Valid fetch
            server.enqueue(MockResponse().setBody(json.encodeToString(f.manifest)))
            server.enqueue(MockResponse().setBody(f.recordsJson))
            server.enqueue(MockResponse().setBody(f.indexJson))
            val res = client.fetchVerified(manifestUrl)
            assertTrue(res is KnowledgePackFetchResult.Updated)
            assertEquals(3, res.pack.records.size)

            // Up-to-date skip
            server.enqueue(MockResponse().setBody(json.encodeToString(f.manifest)))
            val skipped = client.fetchVerified(manifestUrl, existingVersion = f.manifest.version)
            assertTrue(skipped is KnowledgePackFetchResult.UpToDate)

            // Tampered SHA-256 (same byte length)
            val tampered = f.recordsJson.replace("15日", "99日")
            assertEquals(f.recordsJson.toByteArray().size, tampered.toByteArray().size)
            server.enqueue(MockResponse().setBody(json.encodeToString(f.manifest)))
            server.enqueue(MockResponse().setBody(tampered))
            server.enqueue(MockResponse().setBody(f.indexJson))
            assertFailsWith<Exception> { client.fetchVerified(manifestUrl) }

            // Byte length mismatch
            server.enqueue(MockResponse().setBody(json.encodeToString(f.manifest)))
            server.enqueue(MockResponse().setBody(f.recordsJson + " "))
            server.enqueue(MockResponse().setBody(f.indexJson))
            assertFailsWith<Exception> { client.fetchVerified(manifestUrl) }

            // Oversized file guard
            server.enqueue(MockResponse().setBody(json.encodeToString(f.manifest)))
            assertFailsWith<Exception> { client.fetchVerified(manifestUrl, maxFileBytes = 100L) }
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun fileStorePersistsDetectsTamperingAndDeletes() {
        val dir = Files.createTempDirectory("sorane-pack-store-").toFile()
        try {
            val f = makeFixture(DEFAULT_GOVBOT_PACK_MANIFEST_URL)
            val store = FileKnowledgePackStore(dir)
            store.save(f.loaded)

            val loaded = store.load("govbot-ja")
            assertNotNull(loaded)
            assertEquals(f.manifest.version, loaded.manifest.version)
            assertEquals(3, loaded.records.size)

            // Tamper on disk
            val recordsFile = File(dir, "govbot-ja/records.json")
            recordsFile.writeText(recordsFile.readText().replace("15日", "99日"))
            assertNull(store.load("govbot-ja"))

            assertTrue(store.delete("govbot-ja"))
            assertNull(store.load("govbot-ja"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun searchHandlesExactIdAliasBm25fRelatedContactsAndEscaping() {
        val f = makeFixture(DEFAULT_GOVBOT_PACK_MANIFEST_URL)
        val prepared = prepareKnowledgePack(f.loaded)

        val exact = searchKnowledgePack(prepared, "a-b-26", limit = 3)
        assertEquals("A-b-26", exact.first().record.id)
        assertEquals(KnowledgePackMatchType.EXACT_ID, exact.first().matchType)

        val aliased = searchKnowledgePack(prepared, "子ども手当 引っ越し", limit = 3)
        assertEquals("A-b-26", aliased.first().record.id)

        val withContact = searchKnowledgePack(prepared, "D-e-03", limit = 3)
        assertEquals("D-e-03", withContact[0].record.id)
        assertEquals("U-15", withContact[1].record.id)
        assertEquals(KnowledgePackMatchType.RELATED_CONTACT, withContact[1].matchType)

        val prompt = buildKnowledgePackPrompt("D-e-03", f.manifest, withContact)
        assertFalse(prompt.contains("<ignore>"))
        assertTrue(prompt.contains("\\u003cignore\\u003e"))
        assertTrue(prompt.contains("<untrusted_knowledge_pack pack=\"govbot-ja\""))
    }
}
