// routes/farmer.js
const express  = require('express');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const db       = require('../db');
const auth     = require('../middleware/auth');

const router = express.Router();

// ─── Helper: strip password_hash from row ───
function sanitize(row) {
  if (!row) return null;
  const { password_hash, ...safe } = row;
  return safe;
}

// ════════════════════════════════════════
//  POST /api/farmer/signup
// ════════════════════════════════════════
router.post('/signup', [
  body('name').trim().notEmpty().withMessage('Name is required'),
  body('username').trim().isLength({ min: 3 }).withMessage('Username min 3 chars'),
  body('email').isEmail().withMessage('Valid email required'),
  body('password').isLength({ min: 6 }).withMessage('Password min 6 chars'),
  body('age').isInt({ min: 18, max: 100 }).withMessage('Age must be 18–100'),
  body('gender').isIn(['Male', 'Female', 'Other']).withMessage('Invalid gender'),
  body('state').trim().notEmpty().withMessage('State is required'),
  body('farmer_category').trim().notEmpty().withMessage('Category is required'),
  body('annual_income').trim().notEmpty().withMessage('Annual income is required'),
  body('land_size').isFloat({ gt: 0 }).withMessage('Land size must be > 0'),
  body('crop_type').trim().notEmpty().withMessage('Crop type is required'),
  body('farming_type').trim().notEmpty().withMessage('Farming type is required'),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ success: false, errors: errors.array() });
  }

  const {
    name, username, email, password, age, gender,
    state, farmer_category, annual_income,
    land_size, crop_type, farming_type
  } = req.body;

  try {
    const [existing] = await db.query(
      'SELECT id FROM farmers WHERE username = ? OR email = ?',
      [username, email]
    );
    if (existing.length > 0) {
      return res.status(409).json({ success: false, message: 'Username or email already exists' });
    }

    const password_hash = await bcrypt.hash(password, 12);

    const [result] = await db.query(
      `INSERT INTO farmers
        (name, username, email, password_hash, age, gender, state,
         farmer_category, annual_income, land_size, crop_type, farming_type)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [name, username, email, password_hash, age, gender, state,
       farmer_category, annual_income, land_size, crop_type, farming_type]
    );

    const token = jwt.sign(
      { id: result.insertId, username, userType: 'farmer' },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    const [newRow] = await db.query('SELECT * FROM farmers WHERE id = ?', [result.insertId]);
    const fullUser = sanitize(newRow[0]);

    return res.status(201).json({
      success: true,
      message: 'Farmer registered successfully',
      token,
      user: { ...fullUser, userType: 'farmer' }
    });

  } catch (err) {
    console.error('Farmer signup error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ════════════════════════════════════════
//  POST /api/farmer/login
// ════════════════════════════════════════
router.post('/login', [
  body('username').trim().notEmpty().withMessage('Username is required'),
  body('password').notEmpty().withMessage('Password is required'),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ success: false, errors: errors.array() });
  }

  const { username, password } = req.body;

  try {
    const [rows] = await db.query(
      'SELECT * FROM farmers WHERE username = ?',
      [username]
    );

    if (rows.length === 0) {
      return res.status(401).json({ success: false, message: 'Invalid username or password' });
    }

    const farmer = rows[0];
    const match  = await bcrypt.compare(password, farmer.password_hash);

    if (!match) {
      return res.status(401).json({ success: false, message: 'Invalid username or password' });
    }

    const ip = req.ip || req.headers['x-forwarded-for'] || '';
    await db.query(
      'INSERT INTO login_logs (user_type, user_id, username, ip_address) VALUES (?, ?, ?, ?)',
      ['farmer', farmer.id, farmer.username, ip]
    );

    const token = jwt.sign(
      { id: farmer.id, username: farmer.username, userType: 'farmer' },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    return res.json({
      success: true,
      message: 'Login successful',
      token,
      user: { ...sanitize(farmer), userType: 'farmer' }
    });

  } catch (err) {
    console.error('Farmer login error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ════════════════════════════════════════
//  GET /api/farmer/profile  (protected)
// ════════════════════════════════════════
router.get('/profile', auth, async (req, res) => {
  if (req.user.userType !== 'farmer') {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }
  try {
    const [rows] = await db.query('SELECT * FROM farmers WHERE id = ?', [req.user.id]);
    if (rows.length === 0) return res.status(404).json({ success: false, message: 'Farmer not found' });
    return res.json({ success: true, user: sanitize(rows[0]) });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ════════════════════════════════════════
//  PUT /api/farmer/update  (protected)
// ════════════════════════════════════════
router.put('/update', auth, async (req, res) => {
  if (req.user.userType !== 'farmer') {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }

  const {
    name, email, age, gender, state,
    farmer_category, annual_income,
    land_size, crop_type, farming_type
  } = req.body;

  // Basic validation
  if (!name || !name.trim()) {
    return res.status(400).json({ success: false, message: 'Name is required' });
  }
  if (!email || !email.includes('@')) {
    return res.status(400).json({ success: false, message: 'Valid email is required' });
  }

  try {
    // Check if email is taken by another farmer
    const [emailCheck] = await db.query(
      'SELECT id FROM farmers WHERE email = ? AND id != ?',
      [email, req.user.id]
    );
    if (emailCheck.length > 0) {
      return res.status(409).json({ success: false, message: 'Email already in use by another account' });
    }

    await db.query(
      `UPDATE farmers SET
        name            = ?,
        email           = ?,
        age             = ?,
        gender          = ?,
        state           = ?,
        farmer_category = ?,
        annual_income   = ?,
        land_size       = ?,
        crop_type       = ?,
        farming_type    = ?,
        updated_at      = NOW()
       WHERE id = ?`,
      [
        name.trim(),
        email.trim(),
        age             || null,
        gender          || null,
        state           || null,
        farmer_category || null,
        annual_income   || null,
        land_size       || null,
        crop_type       || null,
        farming_type    || null,
        req.user.id
      ]
    );

    // Return updated row
    const [updated] = await db.query('SELECT * FROM farmers WHERE id = ?', [req.user.id]);
    const fullUser  = sanitize(updated[0]);

    console.log(`✅ Farmer profile updated: ${req.user.username}`);

    return res.json({
      success: true,
      message: 'Profile updated successfully',
      user: { ...fullUser, userType: 'farmer' }
    });

  } catch (err) {
    console.error('Farmer update error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ════════════════════════════════════════
//  GET /api/farmer/check-username/:username
// ════════════════════════════════════════
router.get('/check-username/:username', async (req, res) => {
  const [rows] = await db.query(
    'SELECT id FROM farmers WHERE username = ?',
    [req.params.username]
  );
  res.json({ available: rows.length === 0 });
});

module.exports = router;