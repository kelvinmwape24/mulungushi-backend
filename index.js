const express = require('express');
const cors = require('cors');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 10000;

// ============ MIDDLEWARE ============
app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json());
app.use('/uploads', express.static('uploads'));

// Create uploads folder
if (!fs.existsSync('uploads')) {
    fs.mkdirSync('uploads');
}

// ============ FILE UPLOAD ============
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, 'uploads/'),
    filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname)
});
const upload = multer({ storage: storage });

// ============ DATABASE CONNECTION WITH SSL ============
const db = mysql.createConnection({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'mulungushi_db',
    port: process.env.DB_PORT || 3306,
    ssl: {
        rejectUnauthorized: false  // Required for Aiven
    }
});

db.connect((err) => {
    if (err) {
        console.error('❌ Database connection failed:', err);
    } else {
        console.log('✅ Connected to MySQL database!');
    }
});

// ============ AUTH ============

// REGISTER
app.post('/api/auth/register', async (req, res) => {
    const { name, email, password, phone } = req.body;
    
    if (!name || !email || !password) {
        return res.status(400).json({ error: 'All fields are required' });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
        return res.status(400).json({ error: 'Invalid email format' });
    }

    if (password.length < 8) {
        return res.status(400).json({ error: 'Password must be at least 8 characters' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        
        db.query(
            'INSERT INTO users (name, email, password, phone) VALUES (?, ?, ?, ?)',
            [name, email, hashedPassword, phone],
            (err, result) => {
                if (err) {
                    if (err.code === 'ER_DUP_ENTRY') {
                        return res.status(400).json({ error: 'Email already registered' });
                    }
                    return res.status(500).json({ error: 'Database error' });
                }
                
                const token = jwt.sign(
                    { id: result.insertId, email: email },
                    process.env.JWT_SECRET || 'your_jwt_secret_key_here',
                    { expiresIn: '7d' }
                );
                
                res.json({ 
                    message: '✅ User registered!',
                    token,
                    user: { id: result.insertId, name, email, phone, role: 'student' }
                });
            }
        );
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// LOGIN
app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;
    
    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password required' });
    }

    db.query(
        'SELECT * FROM users WHERE email = ?',
        [email],
        async (err, results) => {
            if (err) {
                return res.status(500).json({ error: 'Database error' });
            }
            
            if (results.length === 0) {
                return res.status(401).json({ error: 'Invalid credentials' });
            }
            
            const user = results[0];
            
            const validPassword = await bcrypt.compare(password, user.password);
            if (!validPassword) {
                return res.status(401).json({ error: 'Invalid credentials' });
            }
            
            const token = jwt.sign(
                { id: user.id, email: user.email, role: user.role },
                process.env.JWT_SECRET || 'your_jwt_secret_key_here',
                { expiresIn: '7d' }
            );
            
            res.json({
                message: '✅ Login successful!',
                token,
                user: {
                    id: user.id,
                    name: user.name,
                    email: user.email,
                    phone: user.phone,
                    role: user.role
                }
            });
        }
    );
});

// ============ VERIFY TOKEN ============
const verifyToken = (req, res, next) => {
    const token = req.headers['authorization'];
    
    if (!token) {
        return res.status(401).json({ error: 'Access denied. No token provided.' });
    }
    
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'your_jwt_secret_key_here');
        req.userId = decoded.id;
        req.userRole = decoded.role;
        next();
    } catch (err) {
        res.status(403).json({ error: 'Invalid or expired token' });
    }
};

const isAdmin = (req, res, next) => {
    if (req.userRole !== 'admin') {
        return res.status(403).json({ error: 'Admin access required' });
    }
    next();
};

// ============ BOARDING HOUSES ============

app.get('/api/boarding-houses', (req, res) => {
    db.query(
        'SELECT * FROM boarding_houses ORDER BY created_at DESC',
        (err, results) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            res.json(results);
        }
    );
});

app.post('/api/boarding-houses', verifyToken, (req, res) => {
    const { location, landlord, phone, price, description } = req.body;
    
    if (!location || !landlord || !phone || !price) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    db.query(
        'INSERT INTO boarding_houses (location, landlord, phone, price, description, user_id) VALUES (?, ?, ?, ?, ?, ?)',
        [location, landlord, phone, price, description, req.userId],
        (err, result) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            res.json({ message: '✅ House added!', id: result.insertId });
        }
    );
});

// ============ MISSING RESULTS ============

app.post('/api/missing-results', verifyToken, upload.single('file'), (req, res) => {
    const { name, studentNumber, course, phone, reason } = req.body;
    const fileUrl = req.file ? `/uploads/${req.file.filename}` : null;
    
    if (!name || !studentNumber || !course || !phone) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    db.query(
        `INSERT INTO missing_results 
        (name, student_number, course, phone, reason, file_url, user_id) 
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [name, studentNumber, course, phone, reason, fileUrl, req.userId],
        (err, result) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            res.json({ message: '✅ Results request submitted!', id: result.insertId });
        }
    );
});

// ============ REMARKS ============

app.post('/api/remarks', verifyToken, upload.single('letter'), (req, res) => {
    const { name, studentNumber, course, phone, reason } = req.body;
    const letterUrl = req.file ? `/uploads/${req.file.filename}` : null;
    
    if (!name || !studentNumber || !course || !phone) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    db.query(
        `INSERT INTO remarks 
        (name, student_number, course, phone, reason, letter_url, user_id) 
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [name, studentNumber, course, phone, reason, letterUrl, req.userId],
        (err, result) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            res.json({ message: '✅ Remark request submitted!', id: result.insertId });
        }
    );
});

// ============ PAST PAPERS ============

app.get('/api/past-papers', (req, res) => {
    db.query(
        'SELECT * FROM past_papers ORDER BY year, course_code',
        (err, results) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            res.json(results);
        }
    );
});

app.get('/api/past-papers/year/:year', (req, res) => {
    const { year } = req.params;
    
    db.query(
        'SELECT * FROM past_papers WHERE year = ? ORDER BY course_code',
        [year],
        (err, results) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            res.json(results);
        }
    );
});

// ============ PROFILE ============

app.get('/api/profile', verifyToken, (req, res) => {
    db.query(
        'SELECT id, name, email, phone, role, created_at FROM users WHERE id = ?',
        [req.userId],
        (err, results) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            res.json(results[0]);
        }
    );
});

// ============ CONTACT ============

app.get('/api/contact', (req, res) => {
    res.json({
        phone: '0772662225',
        email: 'Kelvinmwape2110@gmail.com'
    });
});

// ============ START SERVER ============
app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 Backend running on http://localhost:${PORT}`);
    console.log('📋 Secure API endpoints ready!');
});