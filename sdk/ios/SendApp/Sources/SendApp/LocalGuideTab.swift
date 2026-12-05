// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI

struct LocalGuideTab: View {
    @Binding var session: LocalGuideSession
    var onOpenSettings: () -> Void
    @FocusState private var questionFocused: Bool

    var body: some View {
        NavigationStack {
            ScrollViewReader { reader in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 12) {
                        Text("端末内ガイド")
                            .font(.headline)
                        Text("アプリの使い方を検索できます。入力はサーバーに送信されません。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        if session.turns.isEmpty {
                            ForEach(LocalGuide.starterQuestions, id: \.self) { question in
                                Button(question) { submit(question) }
                                    .buttonStyle(.bordered)
                            }
                        }
                        ForEach(session.turns) { turn in
                            GuideTurnView(turn: turn)
                                .id(turn.id)
                        }
                    }
                    .padding()
                }
                .onAppear {
                    if let id = session.turns.last?.id { reader.scrollTo(id, anchor: .bottom) }
                }
                .onChange(of: session.turns.last?.id) { id in
                    if let id { reader.scrollTo(id, anchor: .bottom) }
                }
            }
            .safeAreaInset(edge: .bottom) {
                HStack(spacing: 8) {
                    TextField("使い方を質問", text: Binding(
                        get: { session.question },
                        set: { session.updateQuestion($0) }
                    ))
                    .textFieldStyle(.roundedBorder)
                    .focused($questionFocused)
                    .autocorrectionDisabled()
                    .submitLabel(.search)
                    .onSubmit { submit() }
                    Button("検索") { submit() }
                        .buttonStyle(.borderedProminent)
                        .disabled(session.question.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                .padding()
                .background(.regularMaterial)
            }
            .navigationTitle("AI")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button(action: onOpenSettings) {
                        Label("設定", systemImage: "gearshape")
                    }
                }
            }
        }
    }

    private func submit(_ question: String? = nil) {
        session.submit(question)
        questionFocused = false
    }
}

private struct GuideTurnView: View {
    let turn: GuideTurn

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(turn.question)
                .font(.subheadline.weight(.semibold))
                .frame(maxWidth: .infinity, alignment: .trailing)
            VStack(alignment: .leading, spacing: 8) {
                if turn.articles.isEmpty {
                    Text("該当するガイドが見つかりませんでした。「添付」「カード」「パスキー」などの言葉で検索してください。")
                }
                ForEach(turn.articles, id: \.self) { article in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(article.title).font(.subheadline.weight(.semibold))
                        Text(article.answer).font(.callout)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
        }
    }
}
