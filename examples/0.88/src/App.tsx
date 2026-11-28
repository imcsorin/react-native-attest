import { useEffect, useState } from 'react';
import { Button, ScrollView, StyleSheet, Text, View } from 'react-native';
import { reset } from '@imcsorin/react-native-attest';
import { sendRequest, showAttestations } from './attestFlow';
import { serverUrl, type Verdict } from './verifyServer';

export default function App() {
  const [status, setStatus] = useState('Ready');
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    showAttestations((result) => {
      setVerdict(result);
      setStatus(`Attestation ${result.ok ? 'verified' : 'rejected'}`);
    });
  }, []);

  const onVerify = async () => {
    setBusy(true);
    setVerdict(null);
    setStatus('Sending request…');
    try {
      const { verdict: result, hadToken } = await sendRequest();
      setVerdict(result);
      setStatus(
        !hadToken
          ? 'No token. Expected on a Simulator or emulator; otherwise the console warning says why.'
          : result.attestAgain
            ? 'The server doesn’t know the key. Attesting a new one…'
            : `Request ${result.ok ? 'verified' : 'rejected'}`
      );
    } catch (e: any) {
      setStatus(`Error: ${e.message}`);
    } finally {
      setBusy(false);
    }
  };

  // Only for this example, to try the flow again. A real app calls reset()
  // only when its server doesn't know the key (see attestFlow.ts).
  const onReset = async () => {
    setVerdict(null);
    setStatus('Key reset. Attesting a new one…');
    await reset();
  };

  return (
    <View style={styles.container}>
      <Button
        title="Verify with server"
        onPress={onVerify}
        disabled={busy}
        testID="attest-button"
      />
      <Button
        title="Reset key"
        onPress={onReset}
        disabled={busy}
        testID="reset-button"
      />
      <Text
        style={[
          styles.status,
          verdict && (verdict.ok ? styles.passed : styles.failed),
        ]}
        testID="attest-status"
      >
        {status}
      </Text>
      <Text style={styles.server} testID="attest-server">
        Server: {serverUrl()}
      </Text>
      <ScrollView style={styles.results}>
        {verdict?.checks.map((check) => (
          <View key={check.name} style={styles.check} testID="attest-check">
            <Text style={check.ok ? styles.passed : styles.failed}>
              {check.ok ? '✓' : '✗'}
            </Text>
            <Text style={styles.checkText}>{check.name}</Text>
          </View>
        ))}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    paddingTop: 80,
    paddingHorizontal: 16,
    gap: 12,
  },
  status: {
    textAlign: 'center',
    fontSize: 18,
    fontWeight: '600',
  },
  server: {
    textAlign: 'center',
    color: '#666',
    fontSize: 12,
  },
  results: {
    flex: 1,
  },
  check: {
    flexDirection: 'row',
    gap: 8,
    paddingVertical: 4,
  },
  checkText: {
    flex: 1,
  },
  passed: {
    color: '#1a7f37',
  },
  failed: {
    color: '#cf222e',
  },
});
