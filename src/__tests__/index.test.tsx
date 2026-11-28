import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';

type Attested = { keyId: string; token: string };

const mockNative = {
  isSupported: jest.fn<() => Promise<boolean>>(),
  hasKey: jest.fn<() => Promise<boolean>>(),
  attest: jest.fn<(challenge: string) => Promise<Attested>>(),
  finishAttestation:
    jest.fn<(keyId: string, outcome: string) => Promise<void>>(),
  generateAssertion:
    jest.fn<(challenge: string, body: string) => Promise<string>>(),
  resetKey: jest.fn<() => Promise<void>>(),
};

jest.mock('../NativeReactNativeAttest', () => ({
  __esModule: true,
  default: mockNative,
}));

// A fresh copy for each test, so one test's state can't leak into the next.
let api: typeof import('../index');

const invalidStrings = [null, 42, 'abc\uD800', '\uDC00abc'];
const nonce = 'server-nonce-0123456789';
const attested: Attested = { keyId: 'key-1', token: 'YXR0ZXN0' };
const assertion = 'YXNzZXJ0';
const minute = 60_000;

const nativeError = (code: string, message = code) =>
  Object.assign(new Error(message), { code });

let now = 0;
let getChallenge: jest.Mock<() => Promise<string>>;
let sendAttestation: jest.Mock<(token: string) => Promise<boolean>>;
let warn: jest.Mock<(message: string) => void>;

/** configure() with the default mocks, then waits for it to settle. */
async function start(): Promise<void> {
  api.configure({ getChallenge, sendAttestation });
  await settle();
}

/** Lets background work (the attestation configure() starts) finish. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(() => {
  for (const mock of Object.values(mockNative)) mock.mockReset();
  mockNative.isSupported.mockResolvedValue(true);
  mockNative.hasKey.mockResolvedValue(false);
  mockNative.attest.mockResolvedValue(attested);
  mockNative.finishAttestation.mockResolvedValue(undefined);
  mockNative.generateAssertion.mockResolvedValue(assertion);
  mockNative.resetKey.mockResolvedValue(undefined);
  getChallenge = jest.fn(async () => nonce);
  sendAttestation = jest.fn(async () => true);
  warn = jest.fn();
  jest.spyOn(console, 'warn').mockImplementation(warn);
  now = 1_700_000_000_000;
  jest.spyOn(Date, 'now').mockImplementation(() => now);
  jest.resetModules();
  api = require('../index');
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('configure', () => {
  it('attests in the background when there is no key, and keeps it once accepted', async () => {
    await start();

    expect(mockNative.attest).toHaveBeenCalledWith(nonce);
    expect(sendAttestation).toHaveBeenCalledWith(attested.token);
    expect(mockNative.finishAttestation).toHaveBeenCalledWith(
      'key-1',
      'accepted'
    );
    expect(warn).not.toHaveBeenCalled();
  });

  it('does nothing when a key is already stored', async () => {
    mockNative.hasKey.mockResolvedValue(true);
    await start();

    expect(getChallenge).not.toHaveBeenCalled();
    expect(mockNative.attest).not.toHaveBeenCalled();
  });

  it('skips a device that can’t attest, without asking for a challenge', async () => {
    mockNative.isSupported.mockResolvedValue(false);
    await start();

    await expect(api.getToken()).resolves.toBeNull();
    expect(getChallenge).not.toHaveBeenCalled();
    expect(mockNative.isSupported).toHaveBeenCalledTimes(1);
    expect(warn).not.toHaveBeenCalled();
  });

  it('can be called again without attesting twice', async () => {
    await start();
    await start();

    expect(mockNative.attest).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['no options', undefined],
    ['no getChallenge', { sendAttestation: async () => true }],
    ['no sendAttestation', { getChallenge: async () => nonce }],
  ])('throws INVALID_ARGUMENT with %s', (_, options) => {
    expect(() =>
      api.configure(options as unknown as Parameters<typeof api.configure>[0])
    ).toThrow(expect.objectContaining({ code: 'INVALID_ARGUMENT' }));
    expect(mockNative.isSupported).not.toHaveBeenCalled();
  });
});

describe('attestation', () => {
  it('discards the key when the server rejects it', async () => {
    sendAttestation.mockResolvedValue(false);
    await start();

    expect(mockNative.finishAttestation).toHaveBeenCalledWith(
      'key-1',
      'rejected'
    );
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('rejected'));
    await expect(api.getToken()).resolves.toBeNull();
  });

  it('reports the token as unsent when sendAttestation throws', async () => {
    // One that throws before returning a promise counts the same.
    sendAttestation.mockImplementation(() => {
      throw new Error('offline');
    });
    await start();

    expect(mockNative.finishAttestation).toHaveBeenCalledWith(
      'key-1',
      'failed'
    );
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('offline'));
  });

  it('still settles when finishing fails too', async () => {
    sendAttestation.mockRejectedValue(new Error('offline'));
    mockNative.finishAttestation.mockRejectedValue(new Error('keychain'));
    await start();

    expect(warn).toHaveBeenCalledWith(expect.stringContaining('offline'));
    await expect(api.getToken()).resolves.toBeNull();
  });

  it('treats sendAttestation resolving to something else as unsent', async () => {
    sendAttestation.mockResolvedValue(undefined as unknown as boolean);
    await start();

    expect(mockNative.finishAttestation).toHaveBeenCalledWith(
      'key-1',
      'failed'
    );
  });

  it('warns when native attestation fails', async () => {
    mockNative.attest.mockRejectedValue(nativeError('FAILED', 'boom'));
    await start();

    expect(sendAttestation).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('FAILED: boom'));
  });

  it('remembers UNSUPPORTED from native attestation', async () => {
    mockNative.attest.mockRejectedValue(nativeError('UNSUPPORTED'));
    await start();

    await expect(api.getToken()).resolves.toBeNull();
    expect(getChallenge).toHaveBeenCalledTimes(1);
    expect(warn).not.toHaveBeenCalled();
  });

  it('tries again later when the stored key can’t be read', async () => {
    mockNative.hasKey.mockRejectedValueOnce(nativeError('FAILED', 'locked'));
    await start();
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('locked'));
    expect(getChallenge).not.toHaveBeenCalled();

    mockNative.hasKey.mockResolvedValue(true);
    await expect(api.getToken()).resolves.toBe(assertion);
  });

  it('warns when getChallenge fails', async () => {
    getChallenge.mockRejectedValue(new Error('offline'));
    await start();

    expect(mockNative.attest).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('getChallenge'));
  });

  it.each([
    ['15 ASCII characters', 'a'.repeat(15)],
    ['15 bytes of UTF-8', 'é'.repeat(7) + 'a'],
    ['an empty string', ''],
    ...invalidStrings.map((value) => [String(value), value] as const),
  ])('refuses a bad challenge (%s)', async (_, challenge) => {
    getChallenge.mockResolvedValue(challenge as string);
    await start();

    expect(mockNative.attest).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('16 bytes'));
  });

  it('counts bytes, not characters', async () => {
    // 8 characters, 16 bytes.
    getChallenge.mockResolvedValue('é'.repeat(8));
    await start();

    expect(mockNative.attest).toHaveBeenCalled();
  });
});

describe('retry delay', () => {
  const unavailable = () => nativeError('SERVER_UNAVAILABLE');

  // No jitter, unless a test sets it. Only here: with --coverage, reading an
  // error's stack sorts source maps with a quicksort that picks its pivot with
  // Math.random(), and a constant 0 makes it overflow the stack.
  beforeEach(() => {
    jest.spyOn(Math, 'random').mockReturnValue(0);
  });

  /** Whether the library tries to attest now: asks for a challenge. */
  async function tries(): Promise<boolean> {
    const before = getChallenge.mock.calls.length;
    await api.getToken();
    // getToken() asks for a second challenge once it has a key.
    return getChallenge.mock.calls.length > before;
  }

  /** How long until it tries again, to the second. */
  async function waitNow(): Promise<number> {
    let wait = 0;
    const startedAt = now;
    while (!(await tries())) {
      now += 1000;
      wait += 1000;
    }
    now = startedAt;
    return wait;
  }

  it('returns null without asking for a challenge until the wait is over', async () => {
    mockNative.attest.mockRejectedValueOnce(unavailable());
    await start();

    now += minute - 1000;
    await expect(api.getToken()).resolves.toBeNull();
    expect(getChallenge).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenLastCalledWith(
      expect.stringContaining('tries again in 1 s')
    );

    now += 1000;
    await expect(api.getToken()).resolves.toBe(assertion);
  });

  it('doubles the wait after each failure, up to 4 hours, and resets it after a success', async () => {
    mockNative.attest.mockRejectedValue(unavailable());
    await start();
    const waits: number[] = [];
    for (let i = 0; i < 10; i++) {
      const wait = await waitNow();
      waits.push(wait / minute);
      now += wait;
      await api.getToken(); // Tries, and fails again.
    }
    expect(waits).toEqual([1, 2, 4, 8, 16, 32, 64, 128, 240, 240]);

    now += 240 * minute;
    mockNative.attest.mockResolvedValue(attested);
    await expect(api.getToken()).resolves.toBe(assertion);
    // The key stops working, and attesting a new one fails.
    mockNative.generateAssertion.mockRejectedValueOnce(
      nativeError('NOT_ATTESTED')
    );
    mockNative.attest.mockRejectedValueOnce(unavailable());
    await api.getToken();
    await settle();
    expect(await waitNow()).toBe(minute);
  });

  it('adds up to half again at random', async () => {
    jest.spyOn(Math, 'random').mockReturnValue(0.5);
    mockNative.attest.mockRejectedValueOnce(unavailable());
    await start();

    expect(await waitNow()).toBe(1.25 * minute);
  });

  it.each([
    [
      'the server rejecting the key',
      () => sendAttestation.mockResolvedValueOnce(false),
    ],
    [
      'sendAttestation throwing',
      () => sendAttestation.mockRejectedValueOnce(new Error('offline')),
    ],
    [
      'native failing',
      () => mockNative.attest.mockRejectedValueOnce(nativeError('FAILED')),
    ],
  ])('waits after %s', async (_, arrange) => {
    arrange();
    await start();
    expect(await waitNow()).toBe(minute);
  });

  it.each([
    [
      'getChallenge failing',
      () => getChallenge.mockRejectedValueOnce(new Error('offline')),
    ],
    ['a bad challenge', () => getChallenge.mockResolvedValueOnce('short')],
  ])("doesn't wait after %s", async (_, arrange) => {
    arrange();
    await start();
    expect(await tries()).toBe(true);
  });

  it('treats a clock set back as having waited', async () => {
    mockNative.attest.mockRejectedValueOnce(unavailable());
    await start();

    now -= 24 * 60 * minute;
    await expect(api.getToken()).resolves.toBe(assertion);
  });
});

describe('getToken', () => {
  it('signs a new challenge and the body, and returns the token', async () => {
    await start();

    await expect(api.getToken('{"itemId":"abc"}')).resolves.toBe(assertion);
    await api.getToken();
    expect(mockNative.generateAssertion.mock.calls).toEqual([
      [nonce, '{"itemId":"abc"}'],
      [nonce, ''],
    ]);
    // One challenge for the attestation, one for each token.
    expect(getChallenge).toHaveBeenCalledTimes(3);
  });

  it('waits for the attestation configure() started', async () => {
    let release = () => {};
    sendAttestation.mockImplementationOnce(
      () => new Promise((resolve) => (release = () => resolve(true)))
    );
    api.configure({ getChallenge, sendAttestation });

    const first = api.getToken();
    const second = api.getToken();
    await settle();
    release();

    await expect(first).resolves.toBe(assertion);
    await expect(second).resolves.toBe(assertion);
    expect(mockNative.attest).toHaveBeenCalledTimes(1);
  });

  it('attests a new key when the stored one stopped working', async () => {
    mockNative.hasKey.mockResolvedValue(true);
    mockNative.generateAssertion.mockRejectedValueOnce(
      nativeError('NOT_ATTESTED')
    );
    await start();

    await expect(api.getToken()).resolves.toBeNull();
    await settle();
    expect(mockNative.attest).toHaveBeenCalledTimes(1);
    await expect(api.getToken()).resolves.toBe(assertion);
    expect(warn).not.toHaveBeenCalled();
  });

  it('returns null and remembers a device that can’t attest', async () => {
    mockNative.hasKey.mockResolvedValue(true);
    mockNative.generateAssertion.mockRejectedValue(nativeError('UNSUPPORTED'));
    await start();

    await expect(api.getToken()).resolves.toBeNull();
    await expect(api.getToken()).resolves.toBeNull();
    expect(mockNative.generateAssertion).toHaveBeenCalledTimes(1);
  });

  it('returns null with a warning on other failures', async () => {
    mockNative.hasKey.mockResolvedValue(true);
    mockNative.generateAssertion.mockRejectedValue(
      nativeError('FAILED', 'locked')
    );
    await start();

    await expect(api.getToken()).resolves.toBeNull();
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('FAILED: locked')
    );
  });

  it('returns null when getChallenge fails', async () => {
    mockNative.hasKey.mockResolvedValue(true);
    await start();
    getChallenge.mockRejectedValueOnce(new Error('offline'));

    await expect(api.getToken()).resolves.toBeNull();
    expect(mockNative.generateAssertion).not.toHaveBeenCalled();
  });

  it('throws INVALID_ARGUMENT before configure()', async () => {
    await expect(api.getToken()).rejects.toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
  });

  it.each(invalidStrings)(
    'throws INVALID_ARGUMENT for body %p',
    async (body) => {
      await start();
      await expect(
        api.getToken(body as unknown as string)
      ).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
      expect(mockNative.generateAssertion).not.toHaveBeenCalled();
    }
  );
});

describe('reset', () => {
  it('forgets the key and attests a new one', async () => {
    await start();
    await api.reset();
    await settle();

    expect(mockNative.resetKey).toHaveBeenCalledTimes(1);
    expect(mockNative.attest).toHaveBeenCalledTimes(2);
    await expect(api.getToken()).resolves.toBe(assertion);
  });

  it('makes getToken() wait until the new key is ready', async () => {
    await start();
    let release = () => {};
    mockNative.resetKey.mockImplementationOnce(
      () => new Promise((resolve) => (release = () => resolve()))
    );

    const resetting = api.reset();
    const token = api.getToken();
    release();
    await resetting;

    // Joined the reset, so it didn't sign with the old key.
    await expect(token).resolves.toBeNull();
    await settle();
    expect(mockNative.generateAssertion).not.toHaveBeenCalled();
    await expect(api.getToken()).resolves.toBe(assertion);
  });

  it('warns when it can’t reset', async () => {
    await start();
    mockNative.resetKey.mockRejectedValue(nativeError('FAILED', 'locked'));

    await expect(api.reset()).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('locked'));
  });

  it('throws INVALID_ARGUMENT before configure()', async () => {
    await expect(api.reset()).rejects.toMatchObject({
      code: 'INVALID_ARGUMENT',
    });
  });
});
