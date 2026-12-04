// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.DirectionsCar
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.sorane.send.android.PasskeyPortraitStore
import dev.sorane.send.android.PhysicalCardKind

/**
 * Stylized document card-face visual ("券面イメージ") that never exposes cryptographic keys or DIDs.
 * Clearly distinguishes locked silhouettes from Passkey-unlocked local reference data.
 */
@Composable
fun IdentityCardFace(
    kind: PhysicalCardKind,
    unlocked: Boolean,
    profile: PasskeyPortraitStore.SavedCardProfile? = null,
    summary: PasskeyPortraitStore.StoredCardSummary? = null,
    expanded: Boolean = false,
    showBack: Boolean = false,
    individualNumberRevealed: Boolean = false,
    onToggleRevealIndividualNumber: (() -> Unit)? = null,
    onClick: (() -> Unit)? = null,
) {
    val cardModifier = Modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(20.dp))
        .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)

    when (kind) {
        PhysicalCardKind.MY_NUMBER_CARD -> {
            if (expanded && unlocked && showBack) {
                MyNumberBackCardFace(
                    profile = profile,
                    revealed = individualNumberRevealed,
                    onToggleReveal = onToggleRevealIndividualNumber,
                    modifier = cardModifier,
                )
            } else {
                MyNumberFrontCardFace(
                    unlocked = unlocked,
                    profile = profile,
                    summary = summary,
                    expanded = expanded,
                    modifier = cardModifier,
                )
            }
        }
        PhysicalCardKind.DRIVING_LICENCE -> DrivingLicenceCardFace(
            unlocked = unlocked,
            profile = profile,
            summary = summary,
            expanded = expanded,
            modifier = cardModifier,
        )
        PhysicalCardKind.PASSPORT -> PassportCardFace(
            unlocked = unlocked,
            profile = profile,
            expanded = expanded,
            modifier = cardModifier,
        )
    }
}

@Composable
private fun MyNumberFrontCardFace(
    unlocked: Boolean,
    profile: PasskeyPortraitStore.SavedCardProfile?,
    summary: PasskeyPortraitStore.StoredCardSummary?,
    expanded: Boolean,
    modifier: Modifier,
) {
    val bgBrush = Brush.linearGradient(
        colors = listOf(Color(0xFFFCE7F3), Color(0xFFE0F2FE), Color(0xFFEDE9FE)),
    )
    Box(
        modifier = modifier
            .background(bgBrush)
            .border(1.dp, Color(0xFFCBD5E1), RoundedCornerShape(20.dp)),
    ) {
        Canvas(modifier = Modifier.matchParentSize()) {
            drawCircle(
                color = Color(0x181E50B5),
                radius = size.minDimension * 0.6f,
                center = Offset(size.width * 0.88f, size.height * 0.15f),
            )
            drawCircle(
                color = Color(0x14EC4899),
                radius = size.minDimension * 0.5f,
                center = Offset(size.width * 0.12f, size.height * 0.92f),
                style = Stroke(width = 3f),
            )
        }
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top,
            ) {
                Column {
                    Text(
                        text = "個人番号カード",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF475569),
                    )
                    Text(
                        text = "マイナンバーカード",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.ExtraBold,
                        color = Color(0xFF0F172A),
                    )
                }
                CardStatusPill(
                    unlocked = unlocked,
                    text = if (unlocked) "解除済" else "Passkey保護",
                    bg = Color.White.copy(alpha = 0.8f),
                    fg = Color(0xFF1E293B),
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                PortraitFrame(
                    bitmap = if (unlocked) profile?.portrait else null,
                    placeholderIcon = Icons.Default.Badge,
                    tint = SoraneBrandBlue,
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    CardAttrLine("氏名", if (unlocked) (profile?.name ?: "顔写真のみ保存済") else "●●●● ●●", prominent = true)
                    Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                        CardAttrLine("生年月日", if (unlocked) (profile?.dateOfBirth ?: "—") else "••••-••-••")
                        if (unlocked && !profile?.sex.isNullOrBlank()) {
                            CardAttrLine("性別", formatSexLabel(profile?.sex))
                        }
                    }
                    if (expanded && unlocked && !profile?.address.isNullOrBlank()) {
                        CardAttrLine("住所", profile?.address.orEmpty())
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    GoldChipBadge()
                    val hasNumber = profile?.individualNumber != null || summary?.hasIndividualNumber == true
                    Text(
                        text = when {
                            unlocked && !profile?.expiryDate.isNullOrBlank() -> "有効期限 ${profile?.expiryDate}"
                            hasNumber -> "個人番号あり（選択的開示対応）"
                            else -> "端末内Passkey保護"
                        },
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        color = Color(0xFF334155),
                    )
                }
                Text(
                    text = if (expanded) "ローカル控え" else "開く ›",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFF334155),
                )
            }
        }
    }
}

@Composable
private fun MyNumberBackCardFace(
    profile: PasskeyPortraitStore.SavedCardProfile?,
    revealed: Boolean,
    onToggleReveal: (() -> Unit)?,
    modifier: Modifier,
) {
    val bgBrush = Brush.linearGradient(
        colors = listOf(Color(0xFFE2E8F0), Color(0xFFF1F5F9), Color(0xFFDBEAFE)),
    )
    val rawNumber = profile?.individualNumber
    Box(
        modifier = modifier
            .background(bgBrush)
            .border(1.dp, Color(0xFF94A3B8), RoundedCornerShape(20.dp)),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "マイナンバーカード（裏面）",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFF0F172A),
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = Color(0xFF0F172A).copy(alpha = 0.08f),
                ) {
                    Text(
                        text = "選択的開示対象",
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFF1E293B),
                    )
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = Color.White.copy(alpha = 0.88f),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, Color(0xFFCBD5E1), RoundedCornerShape(12.dp)),
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("個人番号（12桁）", fontSize = 11.sp, color = Color(0xFF475569), fontWeight = FontWeight.Medium)
                        if (rawNumber != null && onToggleReveal != null) {
                            TextButton(onClick = onToggleReveal) {
                                Icon(
                                    imageVector = if (revealed) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                    tint = SoraneBrandBlue,
                                )
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    text = if (revealed) "隠す" else "表示",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = SoraneBrandBlue,
                                )
                            }
                        }
                    }
                    Text(
                        text = when {
                            rawNumber == null -> "未保存（再スキャンで取り込み可）"
                            revealed -> formatMyNumberDigits(rawNumber)
                            else -> "••••  ••••  ••••"
                        },
                        fontSize = if (rawNumber == null) 13.sp else 20.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF0F172A),
                        letterSpacing = if (rawNumber == null) 0.sp else 1.5.sp,
                    )
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                CardAttrLine("氏名", profile?.name ?: "—")
                CardAttrLine("生年月日", profile?.dateOfBirth ?: "—")
            }

            Text(
                text = "会話からの法定提出リクエスト時に、確認のうえ選択的開示できます。",
                fontSize = 11.sp,
                color = Color(0xFF475569),
            )
        }
    }
}

@Composable
private fun DrivingLicenceCardFace(
    unlocked: Boolean,
    profile: PasskeyPortraitStore.SavedCardProfile?,
    summary: PasskeyPortraitStore.StoredCardSummary?,
    expanded: Boolean,
    modifier: Modifier,
) {
    Column(
        modifier = modifier
            .background(Color(0xFFFEFCE8))
            .border(1.dp, Color(0xFFD97706).copy(alpha = 0.45f), RoundedCornerShape(20.dp)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color(0xFFF59E0B))
                .padding(horizontal = 16.dp, vertical = 9.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "運転免許証",
                fontSize = 14.sp,
                fontWeight = FontWeight.ExtraBold,
                color = Color(0xFF0F172A),
            )
            CardStatusPill(
                unlocked = unlocked,
                text = if (unlocked) (profile?.expiryDate?.let { "$it まで有効" } ?: "解除済") else "Passkey保護",
                bg = Color.White.copy(alpha = 0.85f),
                fg = Color(0xFF0F172A),
            )
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color.White)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    CardAttrLine("氏名", if (unlocked) (profile?.name ?: "顔写真のみ保存済") else "●●●● ●●", prominent = true)
                    CardAttrLine("生年月日", if (unlocked) (profile?.dateOfBirth ?: "—") else "••••-••-••")
                    if (expanded && unlocked && !profile?.address.isNullOrBlank()) {
                        CardAttrLine("住所（交付時）", profile?.address.orEmpty())
                    }
                }
                PortraitFrame(
                    bitmap = if (unlocked) profile?.portrait else null,
                    placeholderIcon = Icons.Default.DirectionsCar,
                    tint = Color(0xFFB45309),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (summary?.hasPortrait == true || profile?.portrait != null) "顔写真・ICチップ情報" else "IC運転免許証（ローカル控え）",
                    fontSize = 11.sp,
                    color = Color(0xFF475569),
                )
                Text(
                    text = if (expanded) "ローカル控え" else "開く ›",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFF475569),
                )
            }
        }
    }
}

@Composable
private fun PassportCardFace(
    unlocked: Boolean,
    profile: PasskeyPortraitStore.SavedCardProfile?,
    expanded: Boolean,
    modifier: Modifier,
) {
    if (expanded && unlocked && profile != null) {
        val dataBrush = Brush.linearGradient(
            colors = listOf(Color(0xFFF8FAFC), Color(0xFFEEF2FF), Color(0xFFFDF2F8)),
        )
        Column(
            modifier = modifier
                .background(dataBrush)
                .border(1.dp, Color(0xFF94A3B8), RoundedCornerShape(20.dp))
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "JAPAN PASSPORT / 日本国旅券",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.ExtraBold,
                    color = Color(0xFF881337),
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = Color(0xFF15803D).copy(alpha = 0.14f),
                ) {
                    Text(
                        text = "DG1/SOD 署名証跡あり",
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFF15803D),
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                PortraitFrame(
                    bitmap = profile.portrait,
                    placeholderIcon = Icons.Default.Public,
                    tint = Color(0xFF881337),
                )
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    CardAttrLine("Name", profile.name ?: "—", prominent = true)
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        CardAttrLine("Nationality", profile.nationality ?: "—")
                        CardAttrLine("Sex", formatSexLabel(profile.sex))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        CardAttrLine("DOB", profile.dateOfBirth ?: "—")
                        CardAttrLine("Expiry", profile.expiryDate ?: "—")
                    }
                }
            }
        }
        return
    }

    val coverBrush = Brush.linearGradient(
        colors = listOf(Color(0xFF7F1D1D), Color(0xFF991B1B), Color(0xFF581C1C)),
    )
    Column(
        modifier = modifier
            .background(coverBrush)
            .border(1.dp, Color(0xFFFBBF24).copy(alpha = 0.45f), RoundedCornerShape(20.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Top,
        ) {
            Column {
                Text(
                    text = "JAPAN PASSPORT",
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.5.sp,
                    color = Color(0xFFFDE68A),
                )
                Text(
                    text = "電子旅券（ICAO 9303）",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.White,
                )
            }
            CardStatusPill(
                unlocked = unlocked,
                text = if (unlocked) "解除済" else "署名証跡付",
                bg = Color.Black.copy(alpha = 0.28f),
                fg = Color(0xFFFEF3C7),
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (unlocked && profile != null) "${profile.name.orEmpty()} · 有効期限 ${profile.expiryDate ?: "—"}" else "DG1 / SOD 暗号化保存",
                fontSize = 12.sp,
                color = Color(0xFFFEE2E2),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = "開く ›",
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                color = Color(0xFFFDE68A),
            )
        }
    }
}

@Composable
private fun CardStatusPill(unlocked: Boolean, text: String, bg: Color, fg: Color) {
    Surface(shape = RoundedCornerShape(999.dp), color = bg) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Icon(
                imageVector = if (unlocked) Icons.Default.LockOpen else Icons.Default.Lock,
                contentDescription = null,
                tint = fg,
                modifier = Modifier.size(12.dp),
            )
            Text(text = text, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = fg)
        }
    }
}

@Composable
private fun PortraitFrame(
    bitmap: Bitmap?,
    placeholderIcon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
) {
    Box(
        modifier = Modifier
            .size(width = 62.dp, height = 78.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(Color.White.copy(alpha = 0.72f))
            .border(1.dp, Color(0xFFCBD5E1), RoundedCornerShape(12.dp)),
        contentAlignment = Alignment.Center,
    ) {
        if (bitmap != null) {
            Image(
                bitmap = bitmap.asImageBitmap(),
                contentDescription = "証明書顔写真",
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Icon(
                imageVector = placeholderIcon,
                contentDescription = null,
                tint = tint.copy(alpha = 0.65f),
                modifier = Modifier.size(28.dp),
            )
        }
    }
}

@Composable
private fun GoldChipBadge() {
    Box(
        modifier = Modifier
            .size(width = 28.dp, height = 20.dp)
            .clip(RoundedCornerShape(4.dp))
            .background(
                Brush.linearGradient(listOf(Color(0xFFF6D365), Color(0xFFD4A017), Color(0xFFF3E5AB))),
            )
            .border(1.dp, Color(0xFF92400E).copy(alpha = 0.5f), RoundedCornerShape(4.dp)),
    )
}

@Composable
private fun CardAttrLine(label: String, value: String, prominent: Boolean = false) {
    Column {
        Text(text = label, fontSize = 10.sp, color = Color(0xFF64748B), fontWeight = FontWeight.Medium)
        Text(
            text = value,
            fontSize = if (prominent) 14.sp else 12.sp,
            fontWeight = if (prominent) FontWeight.Bold else FontWeight.SemiBold,
            color = Color(0xFF0F172A),
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

internal fun formatMyNumberDigits(digits: String): String =
    digits.chunked(4).joinToString(" ")

internal fun formatSexLabel(sex: String?): String = when (sex) {
    "M" -> "男"
    "F" -> "女"
    "X" -> "その他"
    else -> "—"
}
