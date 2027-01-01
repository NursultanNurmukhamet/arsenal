// Быстрая разблокировка на macOS: ключ в Secure Enclave, доступ по Touch ID или паролю Mac.
//
// Ключ чипа не покидает его и не требует Keychain, поэтому работает и в сборке без платной подписи.
// Общий секрет получается согласованием ключей (ECDH): одноразовый открытый ключ лежит в файле,
// а закрытый ключ чипа выдаёт результат только после подтверждения пользователем.

import CryptoKit
import Foundation
import LocalAuthentication

private let ok: Int32 = 0
private let cancelled: Int32 = 1
private let unavailable: Int32 = 2
private let failed: Int32 = 3

private func copy(_ data: Data, _ out: UnsafeMutablePointer<UInt8>, _ cap: Int, _ len: UnsafeMutablePointer<Int>) -> Bool {
    guard data.count <= cap else { return false }
    data.copyBytes(to: out, count: data.count)
    len.pointee = data.count
    return true
}

private func code(_ error: Error) -> Int32 {
    let e = error as NSError
    guard e.domain == LAError.errorDomain else { return failed }
    switch LAError.Code(rawValue: e.code) {
    case .userCancel, .appCancel, .systemCancel: return cancelled
    case .biometryNotAvailable, .passcodeNotSet, .notInteractive: return unavailable
    default: return failed
    }
}

/// 0: доступно. 2: нет Secure Enclave или на Mac не задан пароль.
@_cdecl("arsenal_enclave_problem")
public func arsenalEnclaveProblem() -> Int32 {
    guard SecureEnclave.isAvailable else { return unavailable }
    var error: NSError?
    return LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) ? ok : unavailable
}

/// Создаёт ключ в чипе. Подтверждение не запрашивается: секрет считается одноразовым закрытым ключом,
/// который сразу забывается.
/// `key`: ключ чипа в зашифрованном виде и одноразовый открытый ключ. `secret`: общий секрет.
@_cdecl("arsenal_enclave_create")
public func arsenalEnclaveCreate(
    _ key: UnsafeMutablePointer<UInt8>, _ keyCap: Int, _ keyLen: UnsafeMutablePointer<Int>,
    _ peer: UnsafeMutablePointer<UInt8>, _ peerCap: Int, _ peerLen: UnsafeMutablePointer<Int>,
    _ secret: UnsafeMutablePointer<UInt8>, _ secretCap: Int, _ secretLen: UnsafeMutablePointer<Int>
) -> Int32 {
    guard SecureEnclave.isAvailable else { return unavailable }
    var cfError: Unmanaged<CFError>?
    guard
        let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &cfError)
    else { return failed }
    do {
        let chip = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let once = P256.KeyAgreement.PrivateKey()
        let shared = try once.sharedSecretFromKeyAgreement(with: chip.publicKey)
        let bytes = shared.withUnsafeBytes { Data($0) }
        guard copy(chip.dataRepresentation, key, keyCap, keyLen),
            copy(once.publicKey.x963Representation, peer, peerCap, peerLen),
            copy(bytes, secret, secretCap, secretLen)
        else { return failed }
        return ok
    } catch {
        return code(error)
    }
}

/// Получает тот же секрет. Здесь система показывает Touch ID или просит пароль Mac.
@_cdecl("arsenal_enclave_load")
public func arsenalEnclaveLoad(
    _ key: UnsafePointer<UInt8>, _ keyLen: Int,
    _ peer: UnsafePointer<UInt8>, _ peerLen: Int,
    _ secret: UnsafeMutablePointer<UInt8>, _ secretCap: Int, _ secretLen: UnsafeMutablePointer<Int>
) -> Int32 {
    let context = LAContext()
    let russian = Locale.preferredLanguages.first?.hasPrefix("ru") ?? false
    context.localizedReason = russian ? "открыть хранилище" : "unlock the vault"
    do {
        let chip = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: key, count: keyLen), authenticationContext: context)
        let once = try P256.KeyAgreement.PublicKey(x963Representation: Data(bytes: peer, count: peerLen))
        let shared = try chip.sharedSecretFromKeyAgreement(with: once)
        let bytes = shared.withUnsafeBytes { Data($0) }
        return copy(bytes, secret, secretCap, secretLen) ? ok : failed
    } catch {
        return code(error)
    }
}
