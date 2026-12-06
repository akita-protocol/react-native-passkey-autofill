import CryptoKit
import Foundation

// Akita site passkeys answer PRF from the site passkey's own handle, so iOS,
// Android and the wallet (akita-rn `@akta/accounts` sitePrf) compute the same
// output. The vector is computed independently from the WebAuthn PRF formula.

func check(_ condition: Bool, _ message: String) {
  if !condition {
    FileHandle.standardError.write(Data("FAIL: \(message)\n".utf8))
    exit(1)
  }
  print("PASS: \(message)")
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

@main
struct PasskeyPrfHarness {
  static func main() {
    let root = Data((0..<32).map { UInt8($0) })
    let siteSalt = Data(SHA256.hash(data: Data("akita/falcon-1024-site-prf-salt/v1".utf8)))
    let credRandom = Prf.credRandom(
      hdRootSecret: root,
      relyingPartyIdentifier: "Subscriptions.Akita.Community",
      userHandle: "akita subscriptions"
    )
    check(
      hex(Prf.evaluate(credRandom: credRandom, salt: siteSalt, alreadyHashed: false))
        == "3faed542e0afe7d1c89ea28017813aa584d98fdb1130e1512dac8f07d816f871",
      "the site-handle PRF rule matches the shared vector"
    )

    let stamped = StoredPasskeyCredential(
      credentialId: "AAEC",
      relyingPartyIdentifier: "subscriptions.akita.community",
      userName: "Akita Subscriptions",
      userHandle: "ZGVmZ2hpamtsbW5vcHFycw==",
      privateKey: "",
      publicKey: nil,
      createdAt: 1,
      parentKeyId: "root",
      derivationScheme: "akita-hd-root",
      prfHandle: "akita subscriptions"
    )
    let roundTrip = try! JSONDecoder().decode(StoredPasskeyCredential.self, from: JSONEncoder().encode(stamped))
    check(roundTrip.prfHandle == "akita subscriptions", "prfHandle survives persistence")

    var legacyJSON = try! JSONSerialization.jsonObject(with: JSONEncoder().encode(stamped)) as! [String: Any]
    legacyJSON.removeValue(forKey: "prfHandle")
    let legacy = try! JSONDecoder().decode(
      StoredPasskeyCredential.self,
      from: JSONSerialization.data(withJSONObject: legacyJSON)
    )
    check(legacy.prfHandle == nil, "a credential stored before prfHandle keeps its userHandle PRF rule")
  }
}
