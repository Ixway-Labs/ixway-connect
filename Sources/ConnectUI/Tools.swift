import ConnectServiceCore
import SwiftUI

extension Dashboard {
  @ViewBuilder var tools: some View {
    let available = access.tools.filter { !$0.configured }
    heading("Tool settings")
    if !available.isEmpty {
      Text(
        "Review your changes before saving. A shell, project folder or managed setting can override the files visible to this service. Verify each route from your usual working directory."
      )
      .foregroundStyle(.secondary)
    }
    if available.count > 1 {
      Button("Review both tools…") { model.send(.review(available.map(\.id))) }
        .buttonStyle(.borderedProminent).disabled(access.port == nil || access.revoked)
    }
    ForEach(access.tools) { tool in
      GroupBox {
        VStack(alignment: .leading, spacing: 9) {
          Label(toolName(tool.id), systemImage: "terminal").font(.headline)
          Text("\(tool.model) · \(tool.login) login").textSelection(.enabled)
          if tool.changed {
            Label(
              "Settings changed outside Connect. Review your edits before restoring.",
              systemImage: "exclamationmark.triangle")
          }
          if tool.configured {
            if let when = tool.lastResponse {
              Label("Upstream response at \(when.formatted())", systemImage: "checkmark.circle")
            } else {
              Text("Configured. No upstream response seen since the last change or restart.")
                .foregroundStyle(
                  .secondary)
            }
            Button("Disconnect \(toolName(tool.id))…") { decision = .restore([tool.id]) }
          } else {
            Button("Review \(toolName(tool.id))…") { model.send(.review([tool.id])) }
              .disabled(access.port == nil || access.revoked)
          }
          DisclosureGroup("Use on a remote machine") {
            VStack(alignment: .leading, spacing: 6) {
              Text(tool.remoteEndpoint).font(.body.monospaced())
              Text(tool.instructions)
            }.textSelection(.enabled).padding(.top, 5)
          }.disabled(access.revoked)
        }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
      }
    }
  }
}

struct Changes: View {
  @Bindable var model: AccessModel
  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      heading("Review local settings")
      Text(
        "Close these tools before saving. Connect adds a different local credential to each file and keeps the original for restoration."
      )
      ScrollView {
        VStack(alignment: .leading, spacing: 15) {
          ForEach(model.view.review) { row in
            VStack(alignment: .leading, spacing: 7) {
              Text(toolName(row.id)).font(.headline)
              Text(row.file).textSelection(.enabled).font(.body.monospaced())
              Label(row.endpoint, systemImage: "arrow.right").textSelection(.enabled)
              if let tool = model.view.tools.first(where: { $0.id == row.id }) {
                Text("\(tool.model) · \(tool.login) login")
              }
              ForEach(Array(row.notices.enumerated()), id: \.offset) { _, notice in
                Text(notice).foregroundStyle(.secondary)
              }
              Divider()
            }
          }
        }.frame(maxWidth: .infinity, alignment: .leading)
      }
      HStack {
        Spacer()
        Button("Cancel") { model.reviewOpened = false }.keyboardShortcut(.cancelAction)
        Button("Apply changes") {
          if let id = model.view.reviewID {
            model.reviewOpened = false
            model.send(.apply(id))
          }
        }.buttonStyle(.borderedProminent)
          .disabled(model.view.reviewID == nil || model.busy || model.view.port == nil)
      }
    }
    .padding(20).frame(width: 380, height: 440)
  }
}
