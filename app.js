const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const low = require('lowdb');
const FileSync = require('lowdb/adapters/FileSync');

const app = express();
const publicPath = path.join(__dirname, 'public');
const adapter = new FileSync(path.join(__dirname, 'secure_vault.json'));
const db = low(adapter);

// Initialize secure JSON storage
db.defaults({ users: [] }).write();

// Middleware configuration
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(publicPath));
app.use(session({
    secret: 'super-fallback-system-hex-secret-key-1337', // In production, keep this in an env file
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false, httpOnly: true, maxAge: 3600000 }
}));

app.get('/', (req, res) => {
    res.sendFile(path.join(publicPath, 'index.html'));
});

// --- CRYPTOGRAPHIC HELPERS (AES-256-GCM) ---
const ALGORITHM = 'aes-256-gcm';

function encryptData(text, masterKey) {
    const key = crypto.createHash('sha256').update(masterKey).digest();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    const authTag = cipher.getAuthTag().toString('hex');

    return {
        iv: iv.toString('hex'),
        content: encrypted,
        tag: authTag
    };
}

function decryptData(encryptedObj, masterKey) {
    try {
        const key = crypto.createHash('sha256').update(masterKey).digest();
        const iv = Buffer.from(encryptedObj.iv, 'hex');
        const tag = Buffer.from(encryptedObj.tag, 'hex');
        const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
        decipher.setAuthTag(tag);

        let decrypted = decipher.update(encryptedObj.content, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
    } catch (err) {
        return null;
    }
}

// --- API ENDPOINTS ---

app.post('/api/register', async (req, res) => {
    const { username, password, securityKey } = req.body;
    if (!username || !password || !securityKey) {
        return res.status(400).json({ error: 'All fields are required!' });
    }

    const userExists = db.get('users').find({ username: username.toLowerCase() }).value();
    if (userExists) {
        return res.status(400).json({ error: 'Username already taken.' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 12);
        const hashedSecurityKey = await bcrypt.hash(securityKey, 12);

        const newUser = {
            username: username.toLowerCase(),
            password: hashedPassword,
            securityKeyHash: hashedSecurityKey,
            certificate: null
        };

        db.get('users').push(newUser).write();
        res.json({ success: true, message: 'Registration successful!' });
    } catch (e) {
        res.status(500).json({ error: 'Internal Server Security Error' });
    }
});

app.post('/api/login', async (req, res) => {
    const { username, password } = req.body;
    const user = db.get('users').find({ username: username.toLowerCase() }).value();

    if (!user) {
        return res.status(401).json({ error: 'Invalid username or password credentials.' });
    }

    const match = await bcrypt.compare(password, user.password);
    if (!match) {
        return res.status(401).json({ error: 'Invalid username or password credentials.' });
    }

    req.session.username = user.username;
    res.json({ success: true, redirect: '/dashboard' });
});

const requireAuth = (req, res, next) => {
    if (!req.session.username) return res.status(401).json({ error: 'Unauthorized access detected.' });
    next();
};

app.post('/api/certificate/unlock', requireAuth, async (req, res) => {
    const { securityKey } = req.body;
    const user = db.get('users').find({ username: req.session.username }).value();

    const validKey = await bcrypt.compare(securityKey, user.securityKeyHash);
    if (!validKey) {
        return res.status(403).json({ error: 'Access Denied: Invalid Security Key.' });
    }

    if (!user.certificate) {
        return res.json({ success: true, certificateNumber: '', message: 'No certificate saved yet.' });
    }

    const plainCertificate = decryptData(user.certificate, securityKey);
    if (!plainCertificate) {
        return res.status(400).json({ error: 'Decryption processing failure.' });
    }

    res.json({ success: true, certificateNumber: plainCertificate });
});

app.post('/api/certificate/save', requireAuth, async (req, res) => {
    const { securityKey, certificateNumber } = req.body;
    const user = db.get('users').find({ username: req.session.username }).value();

    const validKey = await bcrypt.compare(securityKey, user.securityKeyHash);
    if (!validKey) {
        return res.status(403).json({ error: 'Access Denied: Invalid Security Key Verification.' });
    }

    const encryptedPayload = encryptData(certificateNumber, securityKey);

    db.get('users')
      .find({ username: req.session.username })
      .assign({ certificate: encryptedPayload })
      .write();

    res.json({ success: true, message: 'Certificate encrypted and saved cleanly!' });
});

app.get('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🛡️ Secure Portal running on http://localhost:${PORT}`));