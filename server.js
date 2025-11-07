// server.js - CTF lab (modified to display whoami result on page)
const express = require('express');
const { exec } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');

const app = express();
const PORT = 3000;

// Plain flag shown in browser console when check passes
const FLAG = "c3AzY3RyM0NURnswU19DME1NNE5EX0JMMU5EXzFOSjNDVDEwTl9TVUNDM1NTX1IzRDFSM0NUX0M3Rn0=";

// Public directory
const PUBLIC_DIR = path.join(__dirname, 'public');
if (!fs.existsSync(PUBLIC_DIR)) fs.mkdirSync(PUBLIC_DIR);

// Create some placeholder images/files so "primary" filenames exist
const GALLERY_FILES = ['photo-001.jpg', 'photo-002.jpg', 'photo-003.jpg'];
GALLERY_FILES.forEach(f => {
  const p = path.join(PUBLIC_DIR, f);
  if (!fs.existsSync(p)) fs.writeFileSync(p, `Placeholder for ${f}\n`);
});
const initialRand = path.join(PUBLIC_DIR, 'random.txt');
if (!fs.existsSync(initialRand)) fs.writeFileSync(initialRand, '');

// Get the server username for comparison (account running Node)
const osUserInfo = os.userInfo();
const SERVER_USERNAME = String(osUserInfo.username || '').trim();
console.log('[CTF] server username (os.userInfo().username):', SERVER_USERNAME);

// Platform-aware shell escaping for paths (used when rewriting redirections)
function shellEscapePathForPlatform(p) {
  if (process.platform === 'win32') {
    // Quote for cmd.exe; keep simple
    return `"${p}"`;
  } else {
    // POSIX single-quote escape
    return "'" + String(p).replace(/'/g, "'\"'\"'") + "'";
  }
}

// Regex to find occurrences of "> filename" (no path separators)
const redirRegex = />\s*([^\/\\;&\s'"]+)/g;

// simple HTML escaper
function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/*
  Middleware to handle any GET request for top-level .txt files.
  This avoids Express route regex issues and gives us full control.
*/
app.use((req, res, next) => {
  try {
    if (req.method !== 'GET') return next();

    // requested path without leading slash
    const requested = String(req.path || '').replace(/^\/+/, '');

    // Only handle top-level .txt files (adjust if you want nested directories)
    if (!requested || !requested.toLowerCase().endsWith('.txt')) return next();

    const fullPath = path.join(PUBLIC_DIR, requested);
    const normalized = path.normalize(fullPath);

    // ensure file is inside PUBLIC_DIR
    if (!normalized.startsWith(PUBLIC_DIR)) return res.status(403).send('forbidden');

    if (!fs.existsSync(normalized)) return res.status(404).send('not found');

    const raw = fs.readFileSync(normalized, 'utf8');
    const trimmed = raw.trim();

    // Normalization helper:
    // - take last segment after slash/backslash (handles DOMAIN\user)
    // - remove internal spaces
    // - lowercase
    function normalizeNameForComparison(s) {
      if (!s) return '';
      s = String(s).trim();
      const parts = s.split(/[/\\]/g);
      const last = parts[parts.length - 1] || '';
      return last.replace(/\s+/g, '').toLowerCase();
    }

    const fileNameNormalized = normalizeNameForComparison(trimmed);
    const serverNameNormalized = normalizeNameForComparison(SERVER_USERNAME);

    console.log(`[CTF] .txt request ${requested} -> "${raw.replace(/\n/g, '\\n')}"`);
    console.log('[CTF] compare', fileNameNormalized, serverNameNormalized);

    // match if equal or substring-inclusion (tolerant)
    const match =
      fileNameNormalized.length > 0 &&
      (fileNameNormalized === serverNameNormalized ||
        fileNameNormalized.includes(serverNameNormalized) ||
        serverNameNormalized.includes(fileNameNormalized));

    if (match) {
      // Escape data for safe embedding in HTML and JS string contexts
      const escapedFlagForJs = FLAG.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n');
      const safeContent = trimmed; // raw trimmed content (we'll escape for HTML below)
      const safeContentForJs = safeContent.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n');
      const safeContentForHtml = escapeHtml(safeContent);

      const html = `<!doctype html>
<html><head><meta charset="utf-8"><title>${escapeHtml(requested)} viewer</title></head><body>
<script>
  // Print the FLAG plainly in the browser console
  console.log('${escapedFlagForJs}');
  // Also log the file contents for debugging
  console.log('${safeContentForJs}');
</script>

<!-- Show the whoami result (file contents) directly on the page -->
<main style="font-family:system-ui,Segoe UI,Roboto,Helvetica,Arial; padding:24px;">
  <h1 style="font-size:24px; margin:0 0 8px 0">${safeContentForHtml}</h1>
  <p style="color:#666; margin:0;">${escapeHtml(requested)}</p>
</main>

</body></html>`;

      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.status(200).send(html);
    }

    // Not a match -> return raw .txt
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.status(200).send(raw);

  } catch (err) {
    console.error('[CTF] txt-handler error', err && err.message);
    return res.status(500).send('server error');
  }
});

// Serve static assets (images, etc.)
app.use(express.static(PUBLIC_DIR));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

/*
  Vulnerable endpoint: /image
  Expect query: ?filename=<primary>[;<injection>]
  Example: /image?filename=photo-001.jpg; whoami > random.txt
  Behavior:
   - Rewrite any ">" redirections for bare filenames into absolute paths under PUBLIC_DIR
   - Use fs to check primary file existence (cross-platform)
   - Execute only the injection part (everything after first operator)
*/
app.get('/image', (req, res) => {
  try {
    let param = req.query.filename || '';
    if (!param) return res.status(400).send('{"status":"error","message":"missing filename"}');

    // Rewrite redirections: > random.txt  ->  > "C:\...public\random.txt" (or POSIX escaped)
    let executionString = param.replace(redirRegex, (match, targetFile) => {
      const absTarget = path.resolve(PUBLIC_DIR, targetFile);
      return '> ' + shellEscapePathForPlatform(absTarget);
    });

    // Identify operator and primary part
    const opMatch = executionString.match(/(;|&&|\|)/);
    const primaryPart = executionString.split(/;|&&|\|/)[0].trim();
    const primaryPath = path.join(PUBLIC_DIR, primaryPart);

    // Build injection part (everything after the first operator token)
    let injectionPart = '';
    if (opMatch) {
      const idx = executionString.indexOf(opMatch[0]);
      injectionPart = executionString.substring(idx + opMatch[0].length).trim();
    }

    console.log('[CTF] requested filename param:', param);
    console.log('[CTF] rewritten executionString:', executionString);
    console.log('[CTF] primaryPart:', primaryPart);
    console.log('[CTF] injectionPart:', injectionPart);

    // Cross-platform file existence check using Node
    const fileExists = fs.existsSync(primaryPath);

    // For easy testing allow any primary; set to false to require created files
    const RELAX_FILE_CHECK = true;
    if (!RELAX_FILE_CHECK && !fileExists) {
      return res.status(404).send('{"status":"error","message":"file not found"}');
    }

    if (!injectionPart) {
      return res.status(200).send('{"status":"ok","message":"nothing to execute"}');
    }

    // Execute ONLY the injection part (intentionally vulnerable for CTF)
    console.log('[CTF] executing injection:', injectionPart);
    exec(injectionPart, { timeout: 5000 }, (err, stdout, stderr) => {
      if (err) {
        console.log('[CTF] exec error:', err && err.message);
      }
      console.log('[CTF] exec stdout:', stdout);
      console.log('[CTF] exec stderr:', stderr);

      return res.status(200).send('{"status":"ok","message":"operation executed (blind)"}');
    });
  } catch (err) {
    console.error('[CTF] /image handler error', err && err.message);
    return res.status(500).send('server error');
  }
});

app.listen(PORT, () => {
  console.log(`CTF server running at http://localhost:${PORT}`);
});
