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
            if (err) return res.status(500).json({ error: err.message });
            res.status(201).json({ message: "User created successfully!" });
        });
    } catch (error) {
        res.status(500).json({ error: "Server error" });
    }
});

app.get('/registrations', (req, res) => {
    db.query('SELECT id, username, role, department FROM Users', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

app.get('/registrations/by-dept', (req, res) => {
    db.query('SELECT username, department FROM Users', (err, users) => {
        if (err) return res.status(500).json({ error: err.message });
        const departments = ['IT', 'Engineering', 'Business'];
        let groupedReport = [];
        for (let i = 0; i < departments.length; i++) {
            let deptObj = { department: departments[i], members: [] };
            for (let j = 0; j < users.length; j++) {
                if (users[j].department === departments[i]) {
                    deptObj.members.push(users[j].username);
                }
            }
            groupedReport.push(deptObj);
        }
        res.json(groupedReport);
    });
});

app.delete('/registrations/:id', authenticateToken, authorizeRole(['admin']), (req, res) => {
    const userId = req.params.id;
    const query = 'DELETE FROM Users WHERE id = ?';
    db.query(query, [userId], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        if (result.affectedRows === 0) return res.status(404).json({ error: "User not found" });
        res.json({ message: `User with ID ${userId} deleted successfully` });
    });
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    db.query('SELECT * FROM Users WHERE username = ?', [username], async (err, results) => {
        if (err || results.length === 0) return res.status(401).json({ error: "Auth failed" });
        const user = results[0];
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(401).json({ error: "Invalid password" });
        const token = jwt.sign({ id: user.id, role: user.role }, SECRET_KEY, { expiresIn: '1h' });
        res.json({ token: token });
    });
});

app.get('/profile', authenticateToken, (req, res) => {
    res.json({ message: "Welcome to your protected profile", userData: req.user });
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