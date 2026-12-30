import Testing

@testable import ConnectUI

@Test func disconnectIdentifiesTheScopeWithoutPromisingAnActiveGrant() {
  let one = Decision.restore(["codex"])
  let both = Decision.restore(["claude-code", "codex"])
  #expect(one.title == "Disconnect Codex")
  #expect(both.title == "Disconnect all tools")
  #expect(one.id != both.id)
  for action in [one, both] {
    #expect(action.id != Decision.revoke.id)
    #expect(action.message.contains("gateway access unchanged"))
    #expect(!action.message.contains("stays active"))
  }
}
