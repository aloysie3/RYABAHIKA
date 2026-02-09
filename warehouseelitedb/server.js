const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const db = require('./dbConnect'); 

const app = express();
app.use(express.json());

const SECRET_KEY = "your_tvet_secret_key";

const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ error: "Access denied. No token provided." });

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(403).json({ error: "Invalid or expired token." });
        
        req.user = user;
        next();
    });
};

const authorizeRole = (roles) => {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ error: "Access denied. Insufficient permissions." });
        }
        next();
    };
};

app.post('/register', async (req, res) => {
    try {
        const { username, password, role, department } = req.body;
        const hashedPassword = await bcrypt.hash(password, 10);
        
        const query = 'INSERT INTO Users (username, password, role, department) VALUES (?, ?, ?, ?)';
        db.query(query, [username, hashedPassword, role, department], (err, result) => {
            if (err) {
                if (err.code === 'ER_DUP_ENTRY') {
                    return res.status(400).json({ error: "Username already exists" });
                }
                return res.status(500).json({ error: err.message });
            }
            res.status(201).json({ message: "User created successfully!" });
        });
    } catch (error) {
        res.status(500).json({ error: "Server error during registration" });
    }
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;

    db.query('SELECT * FROM Users WHERE username = ?', [username], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) return res.status(401).json({ error: "User not found" });

        const user = results[0];
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(401).json({ error: "Invalid password" });

        const token = jwt.sign(
            { id: user.id, role: user.role, department: user.department },
            SECRET_KEY,
            { expiresIn: '1h' }
        );

        res.json({ 
            message: "Login successful", 
            token: token 
        });
    });
});

app.get('/profile', authenticateToken, (req, res) => {
    res.json({ 
        message: "Welcome to your protected profile", 
        userData: req.user 
    });
});

app.post('/products', authenticateToken, authorizeRole(['admin']), (req, res) => {
    const { name, description, category, quantity, price } = req.body;
    const query = 'INSERT INTO Products (name, description, category, quantity, price) VALUES (?, ?, ?, ?, ?)';
    
    db.query(query, [name, description, category, quantity, price], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(201).json({ message: "Product added successfully!", productId: result.insertId });
    });
});

app.listen(3000, () => console.log("Server running on port 3000"));