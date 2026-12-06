// File format shared by the admin uploader (tatedb.xyz/admin) and the download page (tateb.online).
// Keep this file identical in both repos.
//
// A file is stored as data/<id>/meta.json plus numbered parts data/<id>/0, data/<id>/1, ...
// Each part holds up to 1 MiB of the file (files uploaded before December 2026 used 2 MiB parts;
// the download side does not depend on the part size). Password protected files are encrypted in the browser
// with AES-256-GCM, using a key made from the password with PBKDF2 (SHA-256, 600,000 rounds), so
// the public repo only ever holds encrypted bytes. Their name and type are encrypted too.

export const CHUNK = 1024 * 1024;
export const ITERATIONS = 600000;
const enc = new TextEncoder(), dec = new TextDecoder();

export function toB64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s);
}
export const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export function newId() {
  return toB64(crypto.getRandomValues(new Uint8Array(9))).replace(/\+/g, '-').replace(/\//g, '_');
}

async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, data, label) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(label) }, key, data));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return out;
}
async function unseal(key, data, label) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(0, 12), additionalData: enc.encode(label) }, key, data.subarray(12)));
}

// Turns a file (Blob, or { name, type, size, bytes }) into meta.json and its parts.
// Calls onPart(index, Uint8Array) for each part in order.
export async function encode(file, id, password, onPart) {
  const size = file.size, parts = Math.max(1, Math.ceil(size / CHUNK));
  // file.bytes is our own in-memory copy; real File objects in new browsers also have a bytes() method, so check the type.
  const mem = file.bytes instanceof Uint8Array ? file.bytes : null;
  const read = async i => mem ? mem.subarray(i * CHUNK, (i + 1) * CHUNK) : new Uint8Array(await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer());
  const info = { name: file.name, type: file.type || 'application/octet-stream', size };
  let meta, key = null;
  if (password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    key = await deriveKey(password, salt, ITERATIONS);
    meta = { v: 1, protected: true, parts, kdf: { name: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: toB64(salt) },
      head: toB64(await seal(key, enc.encode(JSON.stringify(info)), `${id}:head`)) };
  } else {
    meta = { v: 1, protected: false, parts, ...info };
  }
  for (let i = 0; i < parts; i++) {
    const bytes = await read(i);
    await onPart(i, key ? await seal(key, bytes, `${id}:${i}`) : bytes);
  }
  return meta;
}

// Places a file can be read from, in order: the site's own copy (tateb.online), Firebase Storage
// (new uploads), then the files repo on GitHub. The bucket name comes from tatedb.xyz/files-config.json.
export function sources(siteBase, repo = 'tatebrewerio/files', branch = 'main', bucket = null) {
  const list = [`${siteBase.replace(/\/$/, '')}/data`];
  if (bucket && !bucket.startsWith('__')) list.push(path => `https://firebasestorage.googleapis.com/v0/b/${bucket}/o/${encodeURIComponent('files/' + decodeURIComponent(path))}?alt=media`);
  list.push(`https://raw.githubusercontent.com/${repo}/${branch}/data`);
  return list;
}

// Tries each place in turn, starting with the one that worked last time for this list.
async function get(urls, path, kind) {
  let last;
  const order = urls.ok ? [urls.ok, ...urls.filter(u => u !== urls.ok)] : urls;
  for (const base of order) {
    try {
      const res = await fetch(typeof base === 'function' ? base(path) : `${base}/${path}`, { cache: kind === 'json' ? 'no-store' : 'default' });
      if (res.ok) { urls.ok = base; return kind === 'json' ? res.json() : new Uint8Array(await res.arrayBuffer()); }
      last = res.status;
    } catch (e) { last = e; }
  }
  throw Object.assign(new Error(last === 404 || last === 403 ? 'File not found.' : 'Could not load the file. Check your connection.'), { notFound: last === 404 || last === 403 });
}

export const loadMeta = (urls, id) => get(urls, `${encodeURIComponent(id)}/meta.json`, 'json');

// Checks the password and returns the file's details. Throws { wrongPassword: true } if it is wrong.
export async function unlock(meta, id, password) {
  if (!meta.protected) return { info: { name: meta.name, type: meta.type, size: meta.size }, key: null };
  const key = await deriveKey(password || '', fromB64(meta.kdf.salt), meta.kdf.iterations);
  try {
    const info = JSON.parse(dec.decode(await unseal(key, fromB64(meta.head), `${id}:head`)));
    return { info, key };
  } catch { throw Object.assign(new Error('That password is not correct.'), { wrongPassword: true }); }
}

// Downloads every part and returns the file's bytes as a list of pieces.
export async function download(urls, id, meta, key, onProgress) {
  const pieces = [];
  for (let i = 0; i < meta.parts; i++) {
    const raw = await get(urls, `${encodeURIComponent(id)}/${i}`, 'bin');
    pieces.push(key ? await unseal(key, raw, `${id}:${i}`) : raw);
    if (onProgress) onProgress((i + 1) / meta.parts);
  }
  return pieces;
}
