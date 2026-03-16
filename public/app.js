/* ===================================================================
   SecureVault — Client Application
   AES-256-GCM encryption, ECDH key exchange, SHA-256 verification
   =================================================================== */

(() => {
  'use strict';

  // ===================================================================
  // STATE
  // ===================================================================
  const state = {
    token: null,
    user: null,
    eccKeyPair: null,   // CryptoKeyPair { publicKey, privateKey }
    eccPublicJwk: null,
    documents: [],
  };

  const API = '';

  // ===================================================================
  // CRYPTO MODULE — Web Crypto API
  // ===================================================================
  const Crypto = {
    /** Generate ECC P-256 key pair for ECDH */
    async generateECCKeyPair() {
      return crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        true,  // extractable — so we can export the public key
        ['deriveKey', 'deriveBits']
      );
    },

    /** Export public key as JWK */
    async exportPublicKey(key) {
      return crypto.subtle.exportKey('jwk', key);
    },

    /** Import a JWK public key for ECDH */
    async importPublicKey(jwk) {
      return crypto.subtle.importKey(
        'jwk', jwk,
        { name: 'ECDH', namedCurve: 'P-256' },
        true, []
      );
    },

    /** Derive a shared AES-256-GCM wrapping key via ECDH + HKDF */
    async deriveSharedKey(privateKey, publicKey) {
      // First derive raw bits from ECDH
      const sharedBits = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: publicKey },
        privateKey, 256
      );
      // Import as HKDF key material
      const hkdfKey = await crypto.subtle.importKey(
        'raw', sharedBits, 'HKDF', false, ['deriveKey']
      );
      // Derive final AES key via HKDF
      return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('SecureVault-ECDH') },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        true, ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']
      );
    },

    /** Generate a random AES-256-GCM key */
    async generateAESKey() {
      return crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        true, ['encrypt', 'decrypt']
      );
    },

    /** Encrypt data (ArrayBuffer) with AES-256-GCM */
    async encryptAES(data, key) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv }, key, data
      );
      return { ciphertext, iv };
    },

    /** Decrypt data with AES-256-GCM */
    async decryptAES(ciphertext, iv, key) {
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv }, key, ciphertext
      );
    },

    /** Wrap (encrypt) an AES key with another AES key */
    async wrapKey(keyToWrap, wrappingKey) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const wrapped = await crypto.subtle.wrapKey('raw', keyToWrap, wrappingKey, { name: 'AES-GCM', iv });
      return { wrapped, iv };
    },

    /** Unwrap an AES key */
    async unwrapKey(wrappedBuf, iv, unwrappingKey) {
      return crypto.subtle.unwrapKey(
        'raw', wrappedBuf, unwrappingKey,
        { name: 'AES-GCM', iv },
        { name: 'AES-GCM', length: 256 },
        true, ['encrypt', 'decrypt']
      );
    },

    /** SHA-256 hash of data (ArrayBuffer) — returns hex string */
    async sha256(data) {
      const hashBuf = await crypto.subtle.digest('SHA-256', data);
      return Crypto.bufToHex(hashBuf);
    },

    // ---- Helpers ----
    bufToHex(buf) {
      return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
    },
    hexToBuf(hex) {
      const bytes = new Uint8Array(hex.length / 2);
      for (let i = 0; i < hex.length; i += 2) bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
      return bytes.buffer;
    },
    bufToBase64(buf) {
      let binary = '';
      const bytes = new Uint8Array(buf);
      for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
      return btoa(binary);
    },
    base64ToBuf(b64) {
      const binary = atob(b64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      return bytes.buffer;
    },

    /** Derive shared key raw bits as hex (for demo display) */
    async deriveSharedBitsHex(privateKey, publicKey) {
      const bits = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: publicKey },
        privateKey, 256
      );
      return Crypto.bufToHex(bits);
    },
  };

  // ===================================================================
  // API HELPERS
  // ===================================================================
  async function apiFetch(url, opts = {}) {
    const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    const res = await fetch(API + url, { ...opts, headers, body: opts.body ? JSON.stringify(opts.body) : undefined });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Request failed');
    return data;
  }

  // ===================================================================
  // TOAST
  // ===================================================================
  function toast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.textContent = message;
    document.getElementById('toast-container').appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  // ===================================================================
  // VIEW SWITCHING
  // ===================================================================
  function showView(viewId) {
    document.querySelectorAll('.view').forEach(v => v.classList.add('hidden'));
    document.getElementById(`view-${viewId}`).classList.remove('hidden');
    // Nav highlight
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
    const activeNav = document.querySelector(`.nav-btn[data-view="${viewId}"]`);
    if (activeNav) activeNav.classList.add('active');
  }

  // ===================================================================
  // AUTH
  // ===================================================================
  async function handleRegister(e) {
    e.preventDefault();
    const btn = document.getElementById('btn-register');
    const errEl = document.getElementById('auth-error');
    errEl.classList.add('hidden');
    setBtnLoading(btn, true);

    try {
      const username = document.getElementById('register-username').value.trim();
      const password = document.getElementById('register-password').value;
      if (!username || !password) throw new Error('All fields are required');

      // Generate ECC key pair in browser
      const keyPair = await Crypto.generateECCKeyPair();
      const publicJwk = await Crypto.exportPublicKey(keyPair.publicKey);
      const privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);

      const data = await apiFetch('/api/register', {
        method: 'POST',
        body: { username, password, publicKeyJwk: publicJwk },
      });

      // Persist key pair in localStorage
      localStorage.setItem(`sv_keys_${username}`, JSON.stringify({ publicJwk, privateJwk }));

      state.token = data.token;
      state.user = data.user;
      state.eccKeyPair = keyPair;
      state.eccPublicJwk = publicJwk;
      toast('Account created! ECC key pair generated 🔑', 'success');
      enterApp();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    } finally {
      setBtnLoading(btn, false);
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    const btn = document.getElementById('btn-login');
    const errEl = document.getElementById('auth-error');
    errEl.classList.add('hidden');
    setBtnLoading(btn, true);

    try {
      const username = document.getElementById('login-username').value.trim();
      const password = document.getElementById('login-password').value;
      if (!username || !password) throw new Error('All fields are required');

      const data = await apiFetch('/api/login', {
        method: 'POST',
        body: { username, password },
      });

      state.token = data.token;
      state.user = data.user;

      // Try to restore key pair from localStorage
      const savedKeys = localStorage.getItem(`sv_keys_${username}`);
      let keyPair, publicJwk;

      if (savedKeys) {
        const { publicJwk: pubJwk, privateJwk } = JSON.parse(savedKeys);
        const privateKey = await crypto.subtle.importKey(
          'jwk', privateJwk,
          { name: 'ECDH', namedCurve: 'P-256' },
          true, ['deriveKey', 'deriveBits']
        );
        const publicKey = await crypto.subtle.importKey(
          'jwk', pubJwk,
          { name: 'ECDH', namedCurve: 'P-256' },
          true, []
        );
        keyPair = { privateKey, publicKey };
        publicJwk = pubJwk;
      } else {
        // No saved keys — generate new ones
        keyPair = await Crypto.generateECCKeyPair();
        publicJwk = await Crypto.exportPublicKey(keyPair.publicKey);
        const privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
        localStorage.setItem(`sv_keys_${username}`, JSON.stringify({ publicJwk, privateJwk }));
      }

      state.eccKeyPair = keyPair;
      state.eccPublicJwk = publicJwk;

      // Sync public key on server
      await apiFetch('/api/users/publickey', {
        method: 'PUT',
        body: { publicKeyJwk: publicJwk },
      });

      toast('Signed in successfully', 'success');
      enterApp();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    } finally {
      setBtnLoading(btn, false);
    }
  }

  function enterApp() {
    document.getElementById('app-header').classList.remove('hidden');
    document.getElementById('user-greeting').textContent = `🔑 ${state.user.username}`;
    showView('dashboard');
    loadDocuments();
  }

  function handleLogout() {
    state.token = null;
    state.user = null;
    state.eccKeyPair = null;
    state.eccPublicJwk = null;
    state.documents = [];
    document.getElementById('app-header').classList.add('hidden');
    // Reset upload view state
    document.getElementById('upload-progress').classList.add('hidden');
    document.getElementById('upload-result').classList.add('hidden');
    document.getElementById('crypto-details').classList.add('hidden');
    // Reset security demo state
    document.getElementById('demo-results').classList.add('hidden');
    showView('auth');
    toast('Logged out', 'info');
  }

  function setBtnLoading(btn, loading) {
    btn.querySelector('.btn-text').classList.toggle('hidden', loading);
    btn.querySelector('.btn-loader').classList.toggle('hidden', !loading);
    btn.disabled = loading;
  }

  // ===================================================================
  // DOCUMENT LIST
  // ===================================================================
  async function loadDocuments() {
    try {
      state.documents = await apiFetch('/api/documents');
      renderDocuments();
    } catch (err) {
      toast('Failed to load documents: ' + err.message, 'error');
    }
  }

  function renderDocuments() {
    const container = document.getElementById('documents-list');

    if (state.documents.length === 0) {
      container.innerHTML = `
        <div class="empty-state">
          <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
          <h3>No documents yet</h3>
          <p>Upload your first encrypted document to get started</p>
        </div>`;
      return;
    }

    container.innerHTML = state.documents.map((doc, i) => `
      <div class="doc-card glass-card" style="animation-delay:${i * 0.06}s" data-id="${doc.id}">
        <div class="doc-card-header">
          <div class="doc-card-icon">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
          </div>
          <span class="doc-card-badge ${doc.isOwner ? 'badge-owner' : 'badge-shared'}">${doc.isOwner ? 'Owner' : 'Shared'}</span>
        </div>
        <div class="doc-card-name">${escapeHtml(doc.fileName)}</div>
        <div class="doc-card-meta">${doc.isOwner ? 'Uploaded by you' : 'Shared by ' + escapeHtml(doc.ownerName)} · ${new Date(doc.createdAt).toLocaleDateString()}</div>
        <div class="doc-card-actions">
          <button class="btn btn-small btn-ghost" onclick="window.__download('${doc.id}')">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
            Download
          </button>
          ${doc.isOwner ? `<button class="btn btn-small btn-accent" onclick="window.__share('${doc.id}','${escapeHtml(doc.fileName)}')">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
            Share
          </button>` : ''}
        </div>
      </div>
    `).join('');
  }

  // ===================================================================
  // UPLOAD
  // ===================================================================
  function initUpload() {
    const dropzone = document.getElementById('dropzone');
    const fileInput = document.getElementById('file-input');

    dropzone.addEventListener('click', () => fileInput.click());
    dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', e => { e.preventDefault(); dropzone.classList.remove('dragover'); handleFile(e.dataTransfer.files[0]); });
    fileInput.addEventListener('change', () => { if (fileInput.files[0]) handleFile(fileInput.files[0]); });
  }

  async function handleFile(file) {
    if (!file) return;
    const progressEl = document.getElementById('upload-progress');
    const resultEl = document.getElementById('upload-result');
    const cryptoEl = document.getElementById('crypto-details');
    progressEl.classList.remove('hidden');
    resultEl.classList.add('hidden');
    cryptoEl.classList.add('hidden');

    const steps = ['step-read', 'step-hash', 'step-encrypt', 'step-upload'];
    steps.forEach(s => { document.getElementById(s).className = 'step'; });
    const bar = document.getElementById('upload-bar');
    bar.style.width = '0%';

    try {
      // Step 1: Read file
      setStepActive('step-read');
      bar.style.width = '10%';
      const plainBuffer = await file.arrayBuffer();
      setStepDone('step-read');
      bar.style.width = '25%';

      // Step 2: SHA-256 hash
      setStepActive('step-hash');
      const fileHash = await Crypto.sha256(plainBuffer);
      setStepDone('step-hash');
      bar.style.width = '45%';

      // Step 3: Encrypt with AES-256-GCM
      setStepActive('step-encrypt');
      const aesKey = await Crypto.generateAESKey();
      const { ciphertext, iv } = await Crypto.encryptAES(plainBuffer, aesKey);

      // Export the raw AES key (owner keeps this for direct decryption)
      const rawAesKeyBuf = await crypto.subtle.exportKey('raw', aesKey);
      const rawAesKeyB64 = Crypto.bufToBase64(rawAesKeyBuf);
      setStepDone('step-encrypt');
      bar.style.width = '70%';

      // Step 4: Upload
      setStepActive('step-upload');
      await apiFetch('/api/documents/upload', {
        method: 'POST',
        body: {
          fileName: file.name,
          encryptedData: Crypto.bufToBase64(ciphertext),
          iv: Crypto.bufToBase64(iv.buffer),
          fileHash,
          ownerRawAesKey: rawAesKeyB64,
        },
      });
      setStepDone('step-upload');
      bar.style.width = '100%';

      // Show crypto details
      document.getElementById('detail-iv').textContent = Crypto.bufToHex(iv.buffer);
      document.getElementById('detail-hash').textContent = fileHash;
      document.getElementById('detail-original-size').textContent = formatBytes(plainBuffer.byteLength);
      document.getElementById('detail-encrypted-size').textContent = formatBytes(ciphertext.byteLength);
      cryptoEl.classList.remove('hidden');

      resultEl.innerHTML = `<div class="alert" style="background:rgba(52,211,153,0.1);color:var(--success);border:1px solid rgba(52,211,153,0.2);margin-top:1rem">✓ Document encrypted and uploaded successfully!</div>`;
      resultEl.classList.remove('hidden');

      toast('Document uploaded & encrypted!', 'success');
      loadDocuments();
    } catch (err) {
      resultEl.innerHTML = `<div class="alert alert-error" style="margin-top:1rem">✗ Upload failed: ${escapeHtml(err.message)}</div>`;
      resultEl.classList.remove('hidden');
      toast('Upload failed: ' + err.message, 'error');
    }
  }

  function setStepActive(id) { document.getElementById(id).className = 'step active'; }
  function setStepDone(id) { document.getElementById(id).className = 'step done'; }

  // ===================================================================
  // DOWNLOAD & DECRYPT
  // ===================================================================
  window.__download = async function(docId) {
    try {
      toast('Downloading & decrypting…', 'info');
      const doc = await apiFetch(`/api/documents/${docId}/download`);

      const cipherBuf = Crypto.base64ToBuf(doc.encryptedData);
      const iv = new Uint8Array(Crypto.base64ToBuf(doc.iv));

      let aesKey;
      if (doc.isOwner && doc.ownerRawAesKey) {
        // Owner: import the raw AES key directly
        const rawBuf = Crypto.base64ToBuf(doc.ownerRawAesKey);
        aesKey = await crypto.subtle.importKey(
          'raw', rawBuf, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
        );
      } else if (doc.encryptedAesKey) {
        // Shared user: unwrap via ECDH shared secret with the owner
        const encAesObj = JSON.parse(doc.encryptedAesKey);
        const wrappedBuf = Crypto.base64ToBuf(encAesObj.wrapped);
        const wrapIv = new Uint8Array(Crypto.base64ToBuf(encAesObj.iv));

        // Get owner's public key to derive the ECDH shared key
        const users = await apiFetch('/api/users');
        const owner = users.find(u => u.username === doc.ownerName);
        if (!owner) throw new Error('Owner public key not found');
        const ownerPubKey = await Crypto.importPublicKey(owner.publicKeyJwk);
        const sharedKey = await Crypto.deriveSharedKey(state.eccKeyPair.privateKey, ownerPubKey);
        aesKey = await Crypto.unwrapKey(wrappedBuf, wrapIv, sharedKey);
      } else {
        throw new Error('No decryption key available');
      }

      // Decrypt
      const plainBuf = await Crypto.decryptAES(cipherBuf, iv, aesKey);

      // Verify SHA-256
      const hash = await Crypto.sha256(plainBuf);
      if (hash !== doc.fileHash) {
        toast('⚠️ Integrity check FAILED — file may be tampered!', 'error');
      } else {
        toast('✓ SHA-256 hash verified — file integrity intact', 'success');
      }

      // Download
      const blob = new Blob([plainBuf]);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = doc.fileName;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast('Download failed: ' + err.message, 'error');
    }
  };

  // ===================================================================
  // SHARE
  // ===================================================================
  window.__share = async function(docId, docName) {
    const modal = document.getElementById('share-modal');
    const usersList = document.getElementById('users-list');
    const statusEl = document.getElementById('share-status');
    document.getElementById('share-doc-name').textContent = docName;
    statusEl.classList.add('hidden');

    modal.classList.remove('hidden');

    try {
      const users = await apiFetch('/api/users');
      if (users.length === 0) {
        usersList.innerHTML = '<p style="color:var(--text-muted);font-size:0.88rem">No other users registered yet.</p>';
        return;
      }
      usersList.innerHTML = users.map(u => `
        <div class="user-item">
          <span class="user-item-name">👤 ${escapeHtml(u.username)}</span>
          <button class="btn btn-small btn-primary" onclick="window.__shareWith('${docId}','${u.id}','${escapeHtml(u.username)}')">Share via ECDH</button>
        </div>
      `).join('');
    } catch (err) {
      usersList.innerHTML = `<p class="alert alert-error">${escapeHtml(err.message)}</p>`;
    }
  };

  window.__shareWith = async function(docId, recipientId, recipientName) {
    const statusEl = document.getElementById('share-status');
    try {
      statusEl.innerHTML = '<p style="color:var(--accent);font-size:0.88rem">🔄 Performing ECDH key exchange & wrapping AES key…</p>';
      statusEl.classList.remove('hidden');

      // Download the document — as owner we get the raw AES key
      const doc = await apiFetch(`/api/documents/${docId}/download`);
      if (!doc.ownerRawAesKey) throw new Error('Only the owner can share');

      // Import the raw AES key
      const rawBuf = Crypto.base64ToBuf(doc.ownerRawAesKey);
      const aesKey = await crypto.subtle.importKey(
        'raw', rawBuf, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
      );

      // Get recipient's public key
      const users = await apiFetch('/api/users');
      const recipient = users.find(u => u.id === recipientId);
      if (!recipient) throw new Error('Recipient not found');

      const recipientPubKey = await Crypto.importPublicKey(recipient.publicKeyJwk);

      // Derive shared key with recipient via ECDH
      const sharedKey = await Crypto.deriveSharedKey(state.eccKeyPair.privateKey, recipientPubKey);

      // Wrap the AES key with the ECDH shared key
      const newWrapped = await Crypto.wrapKey(aesKey, sharedKey);
      const encryptedAesKeyObj = {
        wrapped: Crypto.bufToBase64(newWrapped.wrapped),
        iv: Crypto.bufToBase64(newWrapped.iv.buffer),
      };

      await apiFetch('/api/documents/share', {
        method: 'POST',
        body: {
          documentId: docId,
          recipientId,
          encryptedAesKey: JSON.stringify(encryptedAesKeyObj),
        },
      });

      statusEl.innerHTML = `<div class="alert" style="background:rgba(52,211,153,0.1);color:var(--success);border:1px solid rgba(52,211,153,0.2)">✓ Shared with ${escapeHtml(recipientName)} via ECDH key exchange!</div>`;
      toast(`Document shared with ${recipientName}`, 'success');
    } catch (err) {
      statusEl.innerHTML = `<div class="alert alert-error">${escapeHtml(err.message)}</div>`;
      toast('Share failed: ' + err.message, 'error');
    }
  };

  // ===================================================================
  // SECURITY DEMO
  // ===================================================================
  let demoData = null;

  async function handleDemoEncrypt() {
    const plaintext = document.getElementById('demo-plaintext').value;
    if (!plaintext.trim()) { toast('Enter some text first', 'error'); return; }

    const plainBuf = new TextEncoder().encode(plaintext);

    // Encrypt with AES-256-GCM
    const aesKey = await Crypto.generateAESKey();
    const { ciphertext, iv } = await Crypto.encryptAES(plainBuf.buffer, aesKey);
    const cipherArr = new Uint8Array(ciphertext);

    // Hash
    const originalHash = await Crypto.sha256(plainBuf.buffer);

    // Decrypt for verification
    const decryptedBuf = await Crypto.decryptAES(ciphertext, iv, aesKey);
    const decryptedText = new TextDecoder().decode(decryptedBuf);
    const decryptedHash = await Crypto.sha256(decryptedBuf);

    // Store for tamper test
    demoData = { ciphertext: ciphertext.slice(0), iv, aesKey, originalHash };

    // Show original vs encrypted
    document.getElementById('demo-original').textContent = plaintext;
    document.getElementById('demo-cipher').textContent = Crypto.bufToBase64(ciphertext);

    // Hex dump
    document.getElementById('demo-hex').textContent = formatHexDump(cipherArr);

    // Hashes
    document.getElementById('demo-hash-original').textContent = originalHash;
    document.getElementById('demo-hash-decrypted').textContent = decryptedHash;
    const matchEl = document.getElementById('demo-hash-match');
    if (originalHash === decryptedHash) {
      matchEl.innerHTML = '<span class="badge badge-success">✓ Hashes Match — Integrity Verified</span>';
    } else {
      matchEl.innerHTML = '<span class="badge badge-error">✗ Hashes Do Not Match!</span>';
    }

    // Reset tamper
    document.getElementById('tamper-result').classList.add('hidden');
    document.getElementById('ecdh-result').classList.add('hidden');
    document.getElementById('demo-results').classList.remove('hidden');
  }

  async function handleDemoTamper() {
    if (!demoData) return;

    // Tamper with a byte in the ciphertext
    const tampered = new Uint8Array(demoData.ciphertext.slice(0));
    tampered[0] ^= 0xff;
    tampered[Math.floor(tampered.length / 2)] ^= 0xAA;

    try {
      await Crypto.decryptAES(tampered.buffer, demoData.iv, demoData.aesKey);
      // If somehow it worked (extremely unlikely with GCM)
      document.getElementById('tamper-message').textContent = 'Decryption unexpectedly succeeded, but hash would not match.';
    } catch (err) {
      document.getElementById('tamper-message').textContent =
        `Error: "${err.message}" — The ciphertext authentication tag is invalid.`;
    }
    document.getElementById('tamper-result').classList.remove('hidden');
  }

  async function handleDemoECDH() {
    // Generate two independent key pairs
    const aliceKP = await Crypto.generateECCKeyPair();
    const bobKP = await Crypto.generateECCKeyPair();

    const alicePubJwk = await Crypto.exportPublicKey(aliceKP.publicKey);
    const bobPubJwk = await Crypto.exportPublicKey(bobKP.publicKey);
    const alicePrivJwk = await crypto.subtle.exportKey('jwk', aliceKP.privateKey);
    const bobPrivJwk = await crypto.subtle.exportKey('jwk', bobKP.privateKey);

    // Derive shared secrets
    const aliceShared = await Crypto.deriveSharedBitsHex(aliceKP.privateKey, bobKP.publicKey);
    const bobShared = await Crypto.deriveSharedBitsHex(bobKP.privateKey, aliceKP.publicKey);

    // Display
    document.getElementById('ecdh-alice-priv').textContent = alicePrivJwk.d;
    document.getElementById('ecdh-alice-pub').textContent = `x: ${alicePubJwk.x}\ny: ${alicePubJwk.y}`;
    document.getElementById('ecdh-bob-priv').textContent = bobPrivJwk.d;
    document.getElementById('ecdh-bob-pub').textContent = `x: ${bobPubJwk.x}\ny: ${bobPubJwk.y}`;
    document.getElementById('ecdh-shared-alice').textContent = aliceShared;
    document.getElementById('ecdh-shared-bob').textContent = bobShared;

    const matchEl = document.getElementById('ecdh-match');
    if (aliceShared === bobShared) {
      matchEl.innerHTML = '<span class="badge badge-success">✓ Identical — Both can encrypt/decrypt without ever sharing the key!</span>';
    } else {
      matchEl.innerHTML = '<span class="badge badge-error">✗ Mismatch (should not happen)</span>';
    }
    document.getElementById('ecdh-result').classList.remove('hidden');
  }

  // ===================================================================
  // PARTICLES BACKGROUND
  // ===================================================================
  function initParticles() {
    const canvas = document.getElementById('particles-canvas');
    const ctx = canvas.getContext('2d');
    let w, h, particles;

    function resize() {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    }
    window.addEventListener('resize', resize);
    resize();

    particles = Array.from({ length: 60 }, () => ({
      x: Math.random() * w, y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.4, vy: (Math.random() - 0.5) * 0.4,
      r: Math.random() * 2 + 0.5,
    }));

    function draw() {
      ctx.clearRect(0, 0, w, h);
      for (const p of particles) {
        p.x += p.vx; p.y += p.vy;
        if (p.x < 0 || p.x > w) p.vx *= -1;
        if (p.y < 0 || p.y > h) p.vy *= -1;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(34,211,238,0.35)';
        ctx.fill();
      }
      // Lines
      for (let i = 0; i < particles.length; i++) {
        for (let j = i + 1; j < particles.length; j++) {
          const dx = particles[i].x - particles[j].x;
          const dy = particles[i].y - particles[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 150) {
            ctx.beginPath();
            ctx.moveTo(particles[i].x, particles[i].y);
            ctx.lineTo(particles[j].x, particles[j].y);
            ctx.strokeStyle = `rgba(34,211,238,${0.08 * (1 - dist / 150)})`;
            ctx.lineWidth = 0.5;
            ctx.stroke();
          }
        }
      }
      requestAnimationFrame(draw);
    }
    draw();
  }

  // ===================================================================
  // HELPERS
  // ===================================================================
  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024, sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  function formatHexDump(arr) {
    let result = '';
    for (let i = 0; i < arr.length && i < 256; i += 16) {
      const offset = i.toString(16).padStart(8, '0');
      const hex = Array.from(arr.slice(i, i + 16)).map(b => b.toString(16).padStart(2, '0')).join(' ');
      const ascii = Array.from(arr.slice(i, i + 16)).map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('');
      result += `${offset}  ${hex.padEnd(48)}  |${ascii}|\n`;
    }
    if (arr.length > 256) result += `\n... (${arr.length - 256} more bytes)\n`;
    return result;
  }

  // ===================================================================
  // INIT
  // ===================================================================
  function init() {
    // Auth tabs
    document.getElementById('tab-login').addEventListener('click', () => {
      document.getElementById('tab-login').classList.add('active');
      document.getElementById('tab-register').classList.remove('active');
      document.getElementById('form-login').classList.remove('hidden');
      document.getElementById('form-register').classList.add('hidden');
      document.getElementById('auth-error').classList.add('hidden');
    });
    document.getElementById('tab-register').addEventListener('click', () => {
      document.getElementById('tab-register').classList.add('active');
      document.getElementById('tab-login').classList.remove('active');
      document.getElementById('form-register').classList.remove('hidden');
      document.getElementById('form-login').classList.add('hidden');
      document.getElementById('auth-error').classList.add('hidden');
    });

    // Auth forms
    document.getElementById('form-login').addEventListener('submit', handleLogin);
    document.getElementById('form-register').addEventListener('submit', handleRegister);
    document.getElementById('btn-logout').addEventListener('click', handleLogout);

    // Nav
    document.querySelectorAll('.nav-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const view = btn.dataset.view;
        if (view === 'dashboard') { showView('dashboard'); loadDocuments(); }
        else if (view === 'upload') showView('upload');
        else if (view === 'security-demo') showView('security-demo');
      });
    });
    document.getElementById('btn-go-upload').addEventListener('click', () => {
      showView('upload');
      document.getElementById('nav-upload').classList.add('active');
      document.getElementById('nav-dashboard').classList.remove('active');
    });

    // Upload
    initUpload();

    // Share modal
    document.getElementById('share-modal-close').addEventListener('click', () => {
      document.getElementById('share-modal').classList.add('hidden');
    });
    document.querySelector('.modal-backdrop')?.addEventListener('click', () => {
      document.getElementById('share-modal').classList.add('hidden');
    });

    // Security demo
    document.getElementById('btn-demo-encrypt').addEventListener('click', handleDemoEncrypt);
    document.getElementById('btn-demo-tamper').addEventListener('click', handleDemoTamper);
    document.getElementById('btn-demo-ecdh').addEventListener('click', handleDemoECDH);

    // Particles
    initParticles();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
