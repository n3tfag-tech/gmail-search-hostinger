// server.js
// Código del servidor Node.js con OAuth2 y Gmail API
import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import cookieSession from 'cookie-session';
import { google } from 'googleapis';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;
const BASE_URL = process.env.BASE_URL;

if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET || !BASE_URL) {
  console.error('Faltan variables de entorno');
  process.exit(1);
}

app.set('trust proxy', 1);
app.use(cookieSession({
  name: 'session',
  keys: [process.env.SESSION_SECRET || 'dev_key'],
  maxAge: 24 * 60 * 60 * 1000,
  httpOnly: true,
  secure: true,
  sameSite: 'lax'
}));

app.use(express.static(path.join(__dirname, 'public')));

const oauth2Client = new google.auth.OAuth2(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  `${BASE_URL}/oauth2callback`
);

const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'];

function ensureAuthed(req, res, next) {
  if (req.session && req.session.tokens) return next();
  return res.status(401).json({ error: 'No autenticado' });
}

app.get('/auth/google', (req, res) => {
  const url = oauth2Client.generateAuthUrl({
    access_type: 'offline',
    scope: GMAIL_SCOPES,
    prompt: 'consent'
  });
  res.redirect(url);
});

app.get('/oauth2callback', async (req, res) => {
  try {
    const { code } = req.query;
    const { tokens } = await oauth2Client.getToken(code);
    req.session.tokens = tokens;
    res.redirect('/');
  } catch (err) {
    res.status(500).send('Error en OAuth');
  }
});

app.get('/logout', (req, res) => {
  req.session = null;
  res.redirect('/');
});

app.get('/api/me', (req, res) => {
  res.json({ loggedIn: Boolean(req.session?.tokens) });
});

app.get('/api/search', ensureAuthed, async (req, res) => {
  try {
    const { address } = req.query;
    if (!address) return res.status(400).json({ error: 'Falta parámetro address' });

    oauth2Client.setCredentials(req.session.tokens);

    const gmail = google.gmail({ version: 'v1', auth: oauth2Client });
    const q = `from:${address} OR to:${address}`;
    const listResp = await gmail.users.messages.list({
      userId: 'me',
      q,
      maxResults: 25
    });

    const messages = listResp.data.messages || [];
    const results = [];
    for (const m of messages) {
      const msg = await gmail.users.messages.get({
        userId: 'me',
        id: m.id,
        format: 'metadata',
        metadataHeaders: ['Subject', 'From', 'To', 'Date']
      });
      const headers = Object.fromEntries(
        (msg.data.payload?.headers || []).map(h => [h.name, h.value])
      );
      results.push({
        id: msg.data.id,
        snippet: msg.data.snippet,
        subject: headers.Subject || '(Sin asunto)',
        from: headers.From || '',
        to: headers.To || '',
        date: headers.Date || ''
      });
    }

    res.json({ query: q, count: results.length, messages: results });
  } catch (err) {
    res.status(500).json({ error: 'Error buscando mensajes' });
  }
});

app.listen(PORT, () => {
  console.log(`Servidor en puerto ${PORT}`);
});
