import tls from 'node:tls';

// Saves a copy of a sent message in the mailbox's Sent folder over IMAP (APPEND), the way a mail app
// does, so emails sent from the dashboard show up in webmail. SMTP itself never stores a copy.
// Uses the SMTP account's login. Settings: IMAP_HOST (enables it), IMAP_PORT (993, TLS),
// IMAP_SENT_FOLDER ("Sent", Zimbra's name for it).

const TIMEOUT_MS = 30_000;
const env = (name: string) => process.env[name]?.trim() || '';

export const imapEnabled = () => Boolean(env('IMAP_HOST') && env('SMTP_USER') && env('SMTP_PASS'));

// IMAP quoted string: only backslash and double quote need escaping; CR/LF are not allowed at all.
function quote(value: string) {
  if (/[\r\n]/.test(value)) throw new Error('IMAP value contains a line break');
  return `"${value.replace(/[\\"]/g, (c) => `\\${c}`)}"`;
}

export function appendToSent(raw: Buffer): Promise<void> {
  const host = env('IMAP_HOST');
  const port = Number(env('IMAP_PORT') || 993);
  const folder = env('IMAP_SENT_FOLDER') || 'Sent';

  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port, servername: env('IMAP_TLS_SERVER_NAME') || host, rejectUnauthorized: env('SMTP_TLS_INSECURE') !== 'true' });
    let buffer = '';
    let step = 0;
    let settled = false;
    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.end();
      if (error) reject(error);
      else resolve();
    };
    const timer = setTimeout(() => { finish(new Error('IMAP timed out')); socket.destroy(); }, TIMEOUT_MS);
    const send = (line: string) => socket.write(`${line}\r\n`);

    // Each response line moves a small state machine: greeting → LOGIN → APPEND (literal) → LOGOUT.
    const onLine = (line: string) => {
      if (step === 0 && line.startsWith('* OK')) {
        step = 1;
        send(`a1 LOGIN ${quote(env('SMTP_USER'))} ${quote(env('SMTP_PASS'))}`);
      } else if (step === 1 && /^a1 /.test(line)) {
        if (!/^a1 OK/i.test(line)) return finish(new Error('IMAP login rejected'));
        step = 2;
        send(`a2 APPEND ${quote(folder)} (\\Seen) {${raw.length}}`);
      } else if (step === 2 && line.startsWith('+')) {
        step = 3;
        socket.write(raw);
        socket.write('\r\n');
      } else if ((step === 2 || step === 3) && /^a2 /.test(line)) {
        if (!/^a2 OK/i.test(line)) return finish(new Error(`IMAP could not save to "${folder}": ${line.slice(3, 120)}`));
        step = 4;
        send('a3 LOGOUT');
        finish();
      }
    };

    socket.setEncoding('utf8');
    socket.on('data', (chunk: string) => {
      buffer += chunk;
      let index;
      while ((index = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);
        onLine(line);
      }
    });
    socket.on('error', (error) => finish(error));
    socket.on('close', () => finish(step >= 4 ? undefined : new Error('IMAP connection closed early')));
  });
}
