// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

let soraneBrandBlue = Color(red: 30.0 / 255.0, green: 80.0 / 255.0, blue: 181.0 / 255.0)
let soraneVerifiedGreen = Color(red: 21.0 / 255.0, green: 128.0 / 255.0, blue: 61.0 / 255.0)
let soraneWarningAmber = Color(red: 180.0 / 255.0, green: 83.0 / 255.0, blue: 9.0 / 255.0)
let soraneSensitiveRose = Color(red: 190.0 / 255.0, green: 18.0 / 255.0, blue: 60.0 / 255.0)

extension PhysicalCardKind {
    var displayTitle: String {
        switch self {
        case .myNumberCard: return "マイナンバーカード"
        case .drivingLicence: return "運転免許証"
        case .passport: return "電子旅券（パスポート）"
        }
    }
}

func formatMyNumberDigits(_ digits: String) -> String {
    var chunks: [String] = []
    var idx = digits.startIndex
    while idx < digits.endIndex {
        let next = digits.index(idx, offsetBy: 4, limitedBy: digits.endIndex) ?? digits.endIndex
        chunks.append(String(digits[idx..<next]))
        idx = next
    }
    return chunks.joined(separator: " ")
}

func formatSexLabel(_ sex: String?) -> String {
    switch sex {
    case "M": return "男"
    case "F": return "女"
    case "X": return "その他"
    default: return "—"
    }
}

/// Stylized document card-face visual ("券面イメージ") that never exposes cryptographic keys or DIDs.
struct IdentityCardFaceView: View {
    let kind: PhysicalCardKind
    let unlocked: Bool
    var profile: SavedCardProfile? = nil
    var summary: StoredCardSummary? = nil
    var expanded: Bool = false
    var showBack: Bool = false
    var individualNumberRevealed: Bool = false
    var onToggleRevealIndividualNumber: (() -> Void)? = nil

    var body: some View {
        switch kind {
        case .myNumberCard:
            if expanded && unlocked && showBack {
                myNumberBackView
            } else {
                myNumberFrontView
            }
        case .drivingLicence:
            drivingLicenceView
        case .passport:
            passportView
        }
    }

    private var myNumberFrontView: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("個人番号カード")
                        .font(.caption2.bold())
                        .foregroundColor(Color(red: 0.28, green: 0.33, blue: 0.41))
                    Text("マイナンバーカード")
                        .font(.subheadline.weight(.heavy))
                        .foregroundColor(Color(red: 0.06, green: 0.09, blue: 0.16))
                }
                Spacer()
                cardStatusPill(
                    unlocked: unlocked,
                    text: unlocked ? "解除済" : "保護済",
                    bg: Color.white.opacity(0.82),
                    fg: Color(red: 0.12, green: 0.16, blue: 0.23)
                )
            }

            HStack(spacing: 12) {
                CardPortraitThumbnail(
                    data: unlocked ? profile?.portraitData : nil,
                    systemIcon: "person.text.rectangle",
                    accent: soraneBrandBlue
                )
                VStack(alignment: .leading, spacing: 4) {
                    attrField("氏名", unlocked ? (profile?.name ?? "顔写真のみ保存済") : "●●●● ●●", prominent: true)
                    HStack(spacing: 14) {
                        attrField("生年月日", unlocked ? (profile?.dateOfBirth ?? "—") : "••••-••-••")
                        if unlocked, let sex = profile?.sex, !sex.isEmpty {
                            attrField("性別", formatSexLabel(sex))
                        }
                    }
                    if expanded && unlocked, let addr = profile?.address, !addr.isEmpty {
                        attrField("住所", addr)
                    }
                }
                Spacer(minLength: 0)
            }

            HStack {
                HStack(spacing: 8) {
                    goldChipBadge
                    let hasNumber = profile?.individualNumber != nil || summary?.hasIndividualNumber == true
                    Text(
                        unlocked && profile?.expiryDate != nil
                            ? "有効期限 \(profile!.expiryDate!)"
                            : (hasNumber ? "個人番号あり（選択的開示対応）" : "端末内暗号化保護")
                    )
                    .font(.caption2.weight(.medium))
                    .foregroundColor(Color(red: 0.20, green: 0.25, blue: 0.33))
                }
                Spacer()
                Text(expanded ? "ローカル控え" : "開く ›")
                    .font(.caption.bold())
                    .foregroundColor(Color(red: 0.20, green: 0.25, blue: 0.33))
            }
            .padding(.top, 2)
        }
        .padding(16)
        .background(
            LinearGradient(
                colors: [
                    Color(red: 0.99, green: 0.91, blue: 0.95),
                    Color(red: 0.88, green: 0.95, blue: 1.0),
                    Color(red: 0.93, green: 0.91, blue: 1.0),
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(Color.gray.opacity(0.35), lineWidth: 1)
        )
    }

    private var myNumberBackView: some View {
        let rawNumber = profile?.individualNumber
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("マイナンバーカード（裏面）")
                    .font(.subheadline.bold())
                    .foregroundColor(Color(red: 0.06, green: 0.09, blue: 0.16))
                Spacer()
                Text("選択的開示対象")
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.black.opacity(0.08))
                    .clipShape(Capsule())
                    .foregroundColor(Color(red: 0.12, green: 0.16, blue: 0.23))
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("個人番号（12桁）")
                        .font(.caption2.weight(.medium))
                        .foregroundColor(Color(red: 0.28, green: 0.33, blue: 0.41))
                    Spacer()
                    if rawNumber != nil, let onToggle = onToggleRevealIndividualNumber {
                        Button(action: onToggle) {
                            Label(
                                individualNumberRevealed ? "隠す" : "表示",
                                systemImage: individualNumberRevealed ? "eye.slash" : "eye"
                            )
                            .font(.caption.bold())
                            .foregroundColor(soraneBrandBlue)
                        }
                        .buttonStyle(.plain)
                    }
                }
                Text(
                    rawNumber == nil
                        ? "未保存（NFC再スキャンで取り込み可）"
                        : (individualNumberRevealed ? formatMyNumberDigits(rawNumber!) : "••••  ••••  ••••")
                )
                .font(rawNumber == nil ? .footnote : .title3.monospaced().bold())
                .foregroundColor(Color(red: 0.06, green: 0.09, blue: 0.16))
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.white.opacity(0.88))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(Color.gray.opacity(0.35), lineWidth: 1)
            )

            HStack(spacing: 16) {
                attrField("氏名", profile?.name ?? "—")
                attrField("生年月日", profile?.dateOfBirth ?? "—")
            }

            Text("会話からの法定提出リクエスト時に、確認のうえ選択的開示できます。")
                .font(.caption2)
                .foregroundColor(Color(red: 0.28, green: 0.33, blue: 0.41))
        }
        .padding(16)
        .background(
            LinearGradient(
                colors: [
                    Color(red: 0.89, green: 0.91, blue: 0.94),
                    Color(red: 0.95, green: 0.96, blue: 0.98),
                    Color(red: 0.86, green: 0.92, blue: 1.0),
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(Color.gray.opacity(0.45), lineWidth: 1)
        )
    }

    private var drivingLicenceView: some View {
        VStack(spacing: 0) {
            HStack {
                Text("運転免許証")
                    .font(.subheadline.weight(.heavy))
                    .foregroundColor(Color(red: 0.06, green: 0.09, blue: 0.16))
                Spacer()
                cardStatusPill(
                    unlocked: unlocked,
                    text: unlocked ? (profile?.expiryDate.map { "\($0) まで有効" } ?? "解除済") : "保護済",
                    bg: Color.white.opacity(0.86),
                    fg: Color(red: 0.06, green: 0.09, blue: 0.16)
                )
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(Color(red: 0.96, green: 0.62, blue: 0.04))

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        attrField("氏名", unlocked ? (profile?.name ?? "顔写真のみ保存済") : "●●●● ●●", prominent: true)
                        attrField("生年月日", unlocked ? (profile?.dateOfBirth ?? "—") : "••••-••-••")
                        if expanded && unlocked, let addr = profile?.address, !addr.isEmpty {
                            attrField("住所（交付時）", addr)
                        }
                    }
                    Spacer(minLength: 0)
                    CardPortraitThumbnail(
                        data: unlocked ? profile?.portraitData : nil,
                        systemIcon: "car.fill",
                        accent: soraneWarningAmber
                    )
                }
                HStack {
                    Text(summary?.hasPortrait == true || profile?.portraitData != nil ? "顔写真・ICチップ情報" : "IC運転免許証（ローカル控え）")
                        .font(.caption2)
                        .foregroundColor(Color(red: 0.28, green: 0.33, blue: 0.41))
                    Spacer()
                    Text(expanded ? "ローカル控え" : "開く ›")
                        .font(.caption.bold())
                        .foregroundColor(Color(red: 0.28, green: 0.33, blue: 0.41))
                }
            }
            .padding(16)
            .background(Color.white)
        }
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(Color(red: 0.85, green: 0.47, blue: 0.02).opacity(0.45), lineWidth: 1)
        )
    }

    @ViewBuilder
    private var passportView: some View {
        if expanded && unlocked, let profile {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("JAPAN PASSPORT / 日本国旅券")
                        .font(.caption.weight(.heavy))
                        .foregroundColor(Color(red: 0.53, green: 0.07, blue: 0.22))
                    Spacer()
                    Text("DG1/SOD 署名証跡あり")
                        .font(.caption2.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(soraneVerifiedGreen.opacity(0.14))
                        .foregroundColor(soraneVerifiedGreen)
                        .clipShape(Capsule())
                }
                HStack(spacing: 12) {
                    CardPortraitThumbnail(
                        data: profile.portraitData,
                        systemIcon: "globe.asia.australia.fill",
                        accent: Color(red: 0.53, green: 0.07, blue: 0.22)
                    )
                    VStack(alignment: .leading, spacing: 4) {
                        attrField("Name", profile.name ?? "—", prominent: true)
                        HStack(spacing: 12) {
                            attrField("Nationality", profile.nationality ?? "—")
                            attrField("Sex", formatSexLabel(profile.sex))
                        }
                        HStack(spacing: 12) {
                            attrField("DOB", profile.dateOfBirth ?? "—")
                            attrField("Expiry", profile.expiryDate ?? "—")
                        }
                    }
                    Spacer(minLength: 0)
                }
            }
            .padding(16)
            .background(
                LinearGradient(
                    colors: [
                        Color(red: 0.97, green: 0.98, blue: 0.99),
                        Color(red: 0.93, green: 0.95, blue: 1.0),
                        Color(red: 0.99, green: 0.95, blue: 0.97),
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .stroke(Color.gray.opacity(0.45), lineWidth: 1)
            )
        } else {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("JAPAN PASSPORT")
                            .font(.caption2.bold())
                            .tracking(1.4)
                            .foregroundColor(Color(red: 0.99, green: 0.90, blue: 0.54))
                        Text("電子旅券（ICAO 9303）")
                            .font(.subheadline.bold())
                            .foregroundColor(.white)
                    }
                    Spacer()
                    cardStatusPill(
                        unlocked: unlocked,
                        text: unlocked ? "解除済" : "署名証跡付",
                        bg: Color.black.opacity(0.28),
                        fg: Color(red: 0.99, green: 0.95, blue: 0.78)
                    )
                }
                HStack {
                    Text(
                        unlocked && profile != nil
                            ? "\(profile?.name ?? "") · 有効期限 \(profile?.expiryDate ?? "—")"
                            : "DG1 / SOD 暗号化保存"
                    )
                    .font(.caption)
                    .foregroundColor(Color(red: 0.99, green: 0.89, blue: 0.89))
                    .lineLimit(1)
                    Spacer()
                    Text("開く ›")
                        .font(.caption.bold())
                        .foregroundColor(Color(red: 0.99, green: 0.90, blue: 0.54))
                }
            }
            .padding(16)
            .background(
                LinearGradient(
                    colors: [
                        Color(red: 0.50, green: 0.11, blue: 0.11),
                        Color(red: 0.60, green: 0.11, blue: 0.11),
                        Color(red: 0.35, green: 0.11, blue: 0.11),
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .stroke(Color(red: 0.98, green: 0.75, blue: 0.14).opacity(0.45), lineWidth: 1)
            )
        }
    }

    private func cardStatusPill(unlocked: Bool, text: String, bg: Color, fg: Color) -> some View {
        HStack(spacing: 4) {
            Image(systemName: unlocked ? "lock.open.fill" : "lock.fill")
                .font(.caption2)
            Text(text)
                .font(.caption2.weight(.semibold))
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(bg)
        .foregroundColor(fg)
        .clipShape(Capsule())
    }

    private var goldChipBadge: some View {
        RoundedRectangle(cornerRadius: 4, style: .continuous)
            .fill(
                LinearGradient(
                    colors: [
                        Color(red: 0.96, green: 0.83, blue: 0.40),
                        Color(red: 0.83, green: 0.63, blue: 0.09),
                        Color(red: 0.95, green: 0.90, blue: 0.67),
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .frame(width: 28, height: 20)
            .overlay(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .stroke(Color(red: 0.57, green: 0.25, blue: 0.05).opacity(0.5), lineWidth: 1)
            )
    }

    private func attrField(_ label: String, _ value: String, prominent: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label)
                .font(.caption2.weight(.medium))
                .foregroundColor(Color(red: 0.39, green: 0.45, blue: 0.55))
            Text(value)
                .font(prominent ? .subheadline.bold() : .caption.weight(.semibold))
                .foregroundColor(Color(red: 0.06, green: 0.09, blue: 0.16))
                .lineLimit(2)
        }
    }
}

struct CardPortraitThumbnail: View {
    let data: Data?
    let systemIcon: String
    let accent: Color

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.white.opacity(0.75))
            if let image = decodedImage {
                image
                    .resizable()
                    .scaledToFill()
            } else {
                Image(systemName: systemIcon)
                    .font(.title2)
                    .foregroundColor(accent.opacity(0.65))
            }
        }
        .frame(width: 62, height: 78)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Color.gray.opacity(0.35), lineWidth: 1)
        )
    }

    private var decodedImage: Image? {
        guard let data else { return nil }
        #if canImport(UIKit)
        if let uiImg = UIImage(data: data) {
            return Image(uiImage: uiImg)
        }
        #elseif canImport(AppKit)
        if let nsImg = NSImage(data: data) {
            return Image(nsImage: nsImg)
        }
        #endif
        return nil
    }
}
