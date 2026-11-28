#import "ReactNativeAttest.h"

#import <CommonCrypto/CommonDigest.h>
#import <DeviceCheck/DeviceCheck.h>
#import <Security/Security.h>
#import <os/lock.h>

// iOS side of react-native-attest, built on Apple's App Attest service.
//
// Apple documents the flow below. Each [n] is cited in the code where it
// applies. Comments marked "Our choice" cover what Apple leaves open.
//
// [1] Establishing your app's integrity: check support, make a key, attest
//     it once, then sign requests with assertions. Start over after a
//     reinstall, restore or device migration.
//     https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
// [2] generateKey(completionHandler:): record the key ID right away; it
//     can't be retrieved later. Apple suggests a key for each user account.
//     https://developer.apple.com/documentation/devicecheck/dcappattestservice/generatekey(completionhandler:)
// [3] attestKey(_:clientDataHash:completionHandler:): after serverUnavailable,
//     retry with the same key. If your server fails to verify the
//     attestation, discard the key ID.
//     https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)
// [4] generateAssertion(_:clientDataHash:completionHandler:): sign a hash of
//     the request, with a server challenge in it.
//     https://developer.apple.com/documentation/devicecheck/dcappattestservice/generateassertion(_:clientdatahash:completionhandler:)
// [5] isSupported: false on a Mac (Mac Catalyst, iPhone apps on Apple silicon)
//     and in most extensions.
//     https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported
// [6] Validating apps that connect to your server: what the server checks.
//     It fixes the token contents here: clientDataHash is SHA-256 of the UTF-8
//     bytes, and the key ID travels with each object.
//     https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
// [7] Preparing to use the App Attest service: rate limits, and separate
//     development and production environments.
//     https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service
// [8] DCError codes: featureUnsupported, invalidInput, invalidKey,
//     serverUnavailable, unknownSystemFailure.
//     https://developer.apple.com/documentation/devicecheck/dcerror-swift.struct
// [9] kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: readable after the
//     first unlock, never in backups or on another device.
//     https://developer.apple.com/documentation/security/ksecattraccessibleafterfirstunlockthisdeviceonly

// Storing the key ID. [2] asks for persistent storage ("for example, by
// writing it to a file"). Our choice: the Keychain [9]. A file or
// UserDefaults reads as empty before the first unlock after a restart, which
// would make the library mint a new key; the Keychain returns an error
// instead, which is reported, never treated as "no key". This-device-only
// matches the keys themselves, which don't survive a restore or migration [1].
// Items do survive a reinstall, unlike the keys; a stale key then fails on
// first use and is forgotten.
//
// Our choice: one key per install, not one per account as [2] suggests. The
// library proves the app and the device, not the user; your server ties users
// to the key.
//
// One item, holding { attestedKeyId, pendingKeyId }:
// - attestedKeyId: accepted by your server, signs assertions.
// - pendingKeyId: made but not yet accepted. It replaces the attested key only
//   once finishAttestation() says your server accepted it, because [3] says to
//   discard a key your server fails to verify. While it's pending, a retry
//   attests it again rather than make another key: after serverUnavailable,
//   as [3] asks, and (our choice, as Firebase App Check does) when the token
//   didn't reach your server. Apple counts keys per device to spot fraud [1].
//
// Never change the service or item name: stored key IDs are found by them, and App Attest keys can't be deleted, so a new name
// would strand every user's key and make each device attest a new one.
static NSString *const AttestKeychainService = @"react-native-attest";
static NSString *const AttestKeychainItem = @"default";

// Our choice (Apple sets no timeout): give up on an App Attest call that never
// completes, so later calls don't queue behind it forever. Reported as
// SERVER_UNAVAILABLE, so the app tries again later. A key that's made after
// this is still kept for the next attest().
static const int64_t AttestTimeoutSeconds = 120;

static NSString *const AttestUnsupportedMessage = @"App Attest is not supported on this device";

typedef void (^AttestCompletion)(id _Nullable value, NSError *_Nullable error);

// Our choice: serial queues, shared by every module instance, so calls never
// interleave, even across reloads. Two attest() calls at once would otherwise
// make two keys, and Apple counts every key a device makes [1].

/// attest() calls, one after the other, so two never make two keys. Only
/// attestation waits here: it calls Apple's servers, and assertions shouldn't
/// queue behind that.
static dispatch_queue_t AttestQueue(void)
{
  static dispatch_queue_t queue;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    queue = dispatch_queue_create("react-native-attest.attest", DISPATCH_QUEUE_SERIAL);
  });
  return queue;
}

/// Everything else: assertions, finishing an attestation, resetting.
static dispatch_queue_t AttestWorkQueue(void)
{
  static dispatch_queue_t queue;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    queue = dispatch_queue_create("react-native-attest", DISPATCH_QUEUE_SERIAL);
  });
  return queue;
}

/// Held while changing the Keychain item, so a read and the write based on it
/// can't interleave with another call's. Never wait for App Attest holding it.
static os_unfair_lock AttestKeychainLock = OS_UNFAIR_LOCK_INIT;

/// The stored key IDs. Either can be nil.
@interface AttestKeys : NSObject
@property (nonatomic, copy, nullable) NSString *attestedKeyId;
@property (nonatomic, copy, nullable) NSString *pendingKeyId;
@end

@implementation AttestKeys
@end

static BOOL AttestSame(NSString *_Nullable a, NSString *_Nullable b)
{
  return a == b || [a isEqualToString:b];
}

static BOOL AttestIsError(NSError *error, DCError code)
{
  return [error.domain isEqualToString:DCErrorDomain] && error.code == code;
}

/// The key is gone, e.g. after a reinstall or a restore from backup [1].
/// Missing keys are reported as invalidKey or invalidInput [8].
static BOOL AttestKeyIsGone(NSError *error)
{
  return AttestIsError(error, DCErrorInvalidKey) || AttestIsError(error, DCErrorInvalidInput);
}

static NSError *AttestTimeoutError(void)
{
  return [NSError errorWithDomain:DCErrorDomain
                             code:DCErrorServerUnavailable
                         userInfo:@{NSLocalizedDescriptionKey : @"App Attest did not respond in time"}];
}

/// Maps DeviceCheck errors [8] to the library's codes, the same on both
/// platforms: featureUnsupported → UNSUPPORTED, serverUnavailable →
/// SERVER_UNAVAILABLE (try again later [3]), anything else → FAILED.
static void AttestReject(RCTPromiseRejectBlock reject, NSError *error)
{
  NSString *code = @"FAILED";
  if (AttestIsError(error, DCErrorFeatureUnsupported)) {
    code = @"UNSUPPORTED";
  } else if (AttestIsError(error, DCErrorServerUnavailable)) {
    code = @"SERVER_UNAVAILABLE";
  }
  reject(code, error.localizedDescription, error);
}

/// App Attest on iPhone and iPad only. [1] asks apps to check isSupported and
/// skip the service when it's false. Our choice: also report UNSUPPORTED on a
/// Mac. [5] says isSupported is false there, but from macOS 27 Macs can
/// attest, and then the server needs an extra macOS-only check of the key's
/// access policy (aclBlob, [6]). Excluding Macs keeps the server the same for
/// every token.
static BOOL AttestServiceSupported(void)
{
  NSProcessInfo *process = NSProcessInfo.processInfo;
  if (process.isMacCatalystApp || process.isiOSAppOnMac) {
    return NO;
  }
  return DCAppAttestService.sharedService.isSupported;
}

/// SHA-256 of the string's UTF-8 bytes. index.tsx only passes well-formed
/// strings, so the encoding can't fail.
static NSData *AttestSHA256(NSString *value)
{
  NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
  NSMutableData *hash = [NSMutableData dataWithLength:CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(data.bytes, (CC_LONG)data.length, (unsigned char *)hash.mutableBytes);
  return hash;
}

/// Runs an App Attest call on the current (serial) queue and waits for its
/// completion handler. If it doesn't answer in time, a value that arrives
/// afterwards goes to `late`, when given, so it isn't lost.
static id AttestAwait(void (^start)(AttestCompletion completion), void (^_Nullable late)(id value), NSError **error)
{
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  NSObject *lock = [NSObject new];
  __block BOOL answered = NO;
  __block BOOL abandoned = NO;
  __block id result = nil;
  __block NSError *failure = nil;
  start(^(id value, NSError *err) {
    BOOL tooLate;
    @synchronized(lock) {
      tooLate = abandoned;
      if (!tooLate) {
        answered = YES;
        result = value;
        failure = err;
      }
    }
    if (!tooLate) {
      dispatch_semaphore_signal(done);
    } else if (value != nil && late != nil) {
      late(value);
    }
  });
  if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, AttestTimeoutSeconds * NSEC_PER_SEC)) != 0) {
    BOOL gaveUp;
    @synchronized(lock) {
      // It may have answered between the timeout and here.
      gaveUp = !answered;
      abandoned = gaveUp;
    }
    if (gaveUp) {
      *error = AttestTimeoutError();
      return nil;
    }
  }
  if (result == nil) {
    *error = failure ?: [NSError errorWithDomain:DCErrorDomain code:DCErrorUnknownSystemFailure userInfo:nil];
  }
  return result;
}

static NSData *_Nullable AttestAttestKey(NSString *keyId, NSData *clientDataHash, NSError **error)
{
  return AttestAwait(
      ^(AttestCompletion completion) {
        [DCAppAttestService.sharedService attestKey:keyId clientDataHash:clientDataHash completionHandler:completion];
      },
      nil,
      error);
}

static NSMutableDictionary *AttestKeychainQuery(void)
{
  return [@{
    (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
    (__bridge id)kSecAttrService : AttestKeychainService,
    (__bridge id)kSecAttrAccount : AttestKeychainItem,
  } mutableCopy];
}

static NSError *AttestKeychainError(OSStatus status)
{
  NSString *message = status == errSecInteractionNotAllowed
      ? @"The Keychain is locked until the device is unlocked for the first time after a restart. Try again later."
      : [NSString stringWithFormat:@"Keychain error %d", (int)status];
  return [NSError errorWithDomain:NSOSStatusErrorDomain
                             code:status
                         userInfo:@{NSLocalizedDescriptionKey : message}];
}

static NSString *_Nullable AttestStringOrNil(id value)
{
  return [value isKindOfClass:NSString.class] ? value : nil;
}

/// Reads the stored key IDs. Returns nil and sets `error` when the Keychain
/// can't be read, e.g. before the first unlock, so that is never mistaken for
/// "no key". A plain read needs no lock: it sees the item before or after a
/// change, never halfway.
static AttestKeys *_Nullable AttestReadKeys(NSError **error)
{
  AttestKeys *keys = [AttestKeys new];
  NSMutableDictionary *query = AttestKeychainQuery();
  query[(__bridge id)kSecReturnData] = @YES;
  query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
  CFTypeRef result = NULL;
  OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
  if (status == errSecItemNotFound) {
    return keys;
  }
  if (status != errSecSuccess) {
    *error = AttestKeychainError(status);
    return nil;
  }
  NSData *data = CFBridgingRelease(result);
  id entry = [data isKindOfClass:NSData.class] ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
  if ([entry isKindOfClass:NSDictionary.class]) {
    keys.attestedKeyId = AttestStringOrNil(entry[@"attestedKeyId"]);
    keys.pendingKeyId = AttestStringOrNil(entry[@"pendingKeyId"]);
  }
  return keys;
}

/// Call holding AttestKeychainLock. Stores the key IDs, or deletes the item
/// when both are nil.
static BOOL AttestSaveKeys(AttestKeys *keys, NSError **error)
{
  NSMutableDictionary *query = AttestKeychainQuery();
  OSStatus status;
  if (keys.attestedKeyId == nil && keys.pendingKeyId == nil) {
    status = SecItemDelete((__bridge CFDictionaryRef)query);
    if (status == errSecItemNotFound) {
      status = errSecSuccess;
    }
  } else {
    NSMutableDictionary *entry = [NSMutableDictionary dictionary];
    entry[@"attestedKeyId"] = keys.attestedKeyId;
    entry[@"pendingKeyId"] = keys.pendingKeyId;
    NSData *data = [NSJSONSerialization dataWithJSONObject:entry options:0 error:nil];
    status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef) @{
      (__bridge id)kSecValueData : data
    });
    if (status == errSecItemNotFound) {
      query[(__bridge id)kSecValueData] = data;
      // [9]: readable in the background once the phone has been unlocked
      // once, and never backed up, like the App Attest key itself [1].
      query[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
      status = SecItemAdd((__bridge CFDictionaryRef)query, NULL);
    }
  }
  if (status != errSecSuccess) {
    *error = AttestKeychainError(status);
    return NO;
  }
  return YES;
}

/// Reads the stored key IDs, lets `change` edit them, and saves the result,
/// with no other change in between. Pass NULL for `error` to make it best
/// effort: a key left behind fails on its next use and is forgotten then.
static BOOL AttestChangeKeys(void (^change)(AttestKeys *keys), NSError **error)
{
  NSError *keychainError = nil;
  BOOL saved = NO;
  os_unfair_lock_lock(&AttestKeychainLock);
  AttestKeys *keys = AttestReadKeys(&keychainError);
  if (keys != nil) {
    change(keys);
    saved = AttestSaveKeys(keys, &keychainError);
  }
  os_unfair_lock_unlock(&AttestKeychainLock);
  if (!saved && error != NULL) {
    *error = keychainError;
  }
  return saved;
}

/// For calls whose only work is changing the key IDs: settles the promise.
static void AttestChangeKeysAndSettle(
    void (^change)(AttestKeys *keys), RCTPromiseResolveBlock resolve, RCTPromiseRejectBlock reject)
{
  NSError *error = nil;
  if (AttestChangeKeys(change, &error)) {
    resolve(nil);
  } else {
    AttestReject(reject, error);
  }
}

/// Best effort: forgets `keyId` as the pending key, unless another call
/// replaced it meanwhile.
static void AttestForgetPending(NSString *keyId)
{
  AttestChangeKeys(
      ^(AttestKeys *keys) {
        if (AttestSame(keys.pendingKeyId, keyId)) {
          keys.pendingKeyId = nil;
        }
      },
      NULL);
}

/// Our choice: one token format on both platforms, so your server reads one
/// shape: base64 of JSON { platform, type, keyId, challenge, ... }. The server
/// needs the key ID with each object [6], and [1] suggests base64 for
/// text-based requests. The challenge travels in the token, so the app sends
/// one value. `field` names the App Attest object, `value`.
static NSString *AttestToken(NSString *type, NSString *keyId, NSString *challenge, NSString *field, NSData *value)
{
  NSDictionary *payload = @{
    @"platform" : @"ios",
    @"type" : type,
    @"keyId" : keyId,
    @"challenge" : challenge,
    field : [value base64EncodedStringWithOptions:0],
  };
  NSData *json = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
  return [json base64EncodedStringWithOptions:0];
}

@implementation ReactNativeAttest

- (void)isSupported:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  resolve(@(AttestServiceSupported()));
}

- (void)hasKey:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  dispatch_async(AttestWorkQueue(), ^{
    NSError *error = nil;
    AttestKeys *keys = AttestReadKeys(&error);
    if (keys == nil) {
      AttestReject(reject, error);
      return;
    }
    // A pending key doesn't count: your server hasn't accepted it yet.
    resolve(@(keys.attestedKeyId != nil));
  });
}

- (void)attest:(NSString *)challenge resolve:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  dispatch_async(AttestQueue(), ^{
    if (!AttestServiceSupported()) {
      reject(@"UNSUPPORTED", AttestUnsupportedMessage, nil);
      return;
    }
    // [1]: the attestation embeds a hash of the server's one-time challenge,
    // SHA-256 of its UTF-8 bytes, as the server checks [6].
    NSData *clientDataHash = AttestSHA256(challenge);
    NSError *error = nil;
    AttestKeys *keys = AttestReadKeys(&error);
    if (keys == nil) {
      AttestReject(reject, error);
      return;
    }
    NSData *attestation = nil;

    // [3]: after serverUnavailable, try again later with the same key, so the
    // pending key is reused. [3] says "the same key and client data hash"; the
    // hash can't be the same, because your server's challenges are single-use,
    // but reusing the key keeps what [3] is protecting: the device's key count.
    // The attested key isn't reused: calling attest() again means the server
    // wants a new one. Until the new key is accepted, the old one keeps
    // signing assertions.
    NSString *keyId = keys.pendingKeyId;
    if (keyId != nil) {
      attestation = AttestAttestKey(keyId, clientDataHash, &error);
      // The key is gone: start over with a new one.
      if (attestation == nil && AttestKeyIsGone(error)) {
        AttestForgetPending(keyId);
        keyId = nil;
      }
    }

    if (keyId == nil) {
      keyId = AttestAwait(
          ^(AttestCompletion completion) {
            [DCAppAttestService.sharedService generateKeyWithCompletionHandler:completion];
          },
          ^(NSString *lateKeyId) {
            // The key was made after we gave up. Apple counts every key a
            // device makes [1], so keep it for the next attest() to use,
            // unless another attest() made one meanwhile.
            AttestChangeKeys(
                ^(AttestKeys *stored) {
                  if (stored.pendingKeyId == nil) {
                    stored.pendingKeyId = lateKeyId;
                  }
                },
                NULL);
          },
          &error);
      if (keyId == nil) {
        AttestReject(reject, error);
        return;
      }
      // [2]: record the key ID right away. Saved before attesting, so a retry
      // can reuse it.
      if (!AttestChangeKeys(
              ^(AttestKeys *stored) {
                stored.pendingKeyId = keyId;
              },
              &error)) {
        AttestReject(reject, error);
        return;
      }
      attestation = AttestAttestKey(keyId, clientDataHash, &error);
    }

    if (attestation == nil) {
      // [1]: "For any other error, discard the key identifier and create a new
      // key when you want to try again."
      if (!AttestIsError(error, DCErrorServerUnavailable)) {
        AttestForgetPending(keyId);
      }
      AttestReject(reject, error);
      return;
    }

    // The key stays pending until finishAttestation() reports your server's answer.
    resolve(@{
      @"keyId" : keyId,
      @"token" : AttestToken(@"attestation", keyId, challenge, @"attestation", attestation),
    });
  });
}

- (void)finishAttestation:(NSString *)keyId
                  outcome:(NSString *)outcome
                  resolve:(RCTPromiseResolveBlock)resolve
                   reject:(RCTPromiseRejectBlock)reject
{
  dispatch_async(AttestWorkQueue(), ^{
    BOOL accepted = [outcome isEqualToString:@"accepted"];
    BOOL rejected = [outcome isEqualToString:@"rejected"];
    AttestChangeKeysAndSettle(
        ^(AttestKeys *keys) {
          // Not pending any more: reset meanwhile, or finished already.
          if (!AttestSame(keys.pendingKeyId, keyId)) {
            return;
          }
          if (accepted) {
            keys.attestedKeyId = keyId;
            keys.pendingKeyId = nil;
          } else if (rejected) {
            // [3]: "If your server fails to verify the attestation object,
            // discard the key identifier."
            keys.pendingKeyId = nil;
          }
          // Otherwise the token didn't reach your server. Our choice, as
          // Firebase App Check does: keep the key, so the next attest()
          // attests it again rather than add to the device's key count [1].
        },
        resolve,
        reject);
  });
}

- (void)generateAssertion:(NSString *)challenge
                     body:(NSString *)body
                  resolve:(RCTPromiseResolveBlock)resolve
                   reject:(RCTPromiseRejectBlock)reject
{
  dispatch_async(AttestWorkQueue(), ^{
    if (!AttestServiceSupported()) {
      reject(@"UNSUPPORTED", AttestUnsupportedMessage, nil);
      return;
    }
    // [1], [4]: the request with a one-time challenge in it, so the assertion
    // covers both. Our choice: the client data is the challenge, a newline,
    // then the request body, which your server rebuilds from the token's
    // challenge and the body it received, and hashes the same way [6].
    NSString *clientData = [NSString stringWithFormat:@"%@\n%@", challenge, body];
    NSData *clientDataHash = AttestSHA256(clientData);
    NSError *error = nil;
    AttestKeys *keys = AttestReadKeys(&error);
    if (keys == nil) {
      AttestReject(reject, error);
      return;
    }
    NSString *keyId = keys.attestedKeyId;
    if (keyId == nil) {
      reject(@"NOT_ATTESTED", @"No attested key", nil);
      return;
    }

    NSData *assertion = AttestAwait(
        ^(AttestCompletion completion) {
          [DCAppAttestService.sharedService generateAssertion:keyId
                                               clientDataHash:clientDataHash
                                            completionHandler:completion];
        },
        nil,
        &error);

    if (assertion == nil) {
      // These mean the key can't be used any more, e.g. after a reinstall, a
      // restore from backup or a device migration, when [1] says to start
      // over. Our choice, the same set Firebase App Check resets on: forget the
      // key and report NOT_ATTESTED, so the library attests a new one.
      if (AttestKeyIsGone(error) || AttestIsError(error, DCErrorUnknownSystemFailure)) {
        AttestChangeKeys(
            ^(AttestKeys *stored) {
              if (AttestSame(stored.attestedKeyId, keyId)) {
                stored.attestedKeyId = nil;
              }
            },
            NULL);
        reject(@"NOT_ATTESTED", @"The attested key is no longer valid", error);
        return;
      }
      AttestReject(reject, error);
      return;
    }

    resolve(AttestToken(@"assertion", keyId, challenge, @"assertion", assertion));
  });
}

- (void)resetKey:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  dispatch_async(AttestWorkQueue(), ^{
    // App Attest has no API to delete a key; forgetting the ID is all that's
    // possible. The key itself goes away when the app is uninstalled.
    AttestChangeKeysAndSettle(
        ^(AttestKeys *keys) {
          keys.attestedKeyId = nil;
          keys.pendingKeyId = nil;
        },
        resolve,
        reject);
  });
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::NativeReactNativeAttestSpecJSI>(params);
}

+ (NSString *)moduleName
{
  return @"ReactNativeAttest";
}

@end
