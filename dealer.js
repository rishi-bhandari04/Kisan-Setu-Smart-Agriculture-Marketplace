const express  = require('express');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const db       = require('../db');
const auth     = require('../middleware/auth');

const router = express.Router();

function sanitize(row) {
  if (!row) return null;
  const { password_hash, ...safe } = row;
  return safe;
}


//  POST /api/dealer/signup

router.post('/signup', [
  body('name').trim().notEmpty().withMessage('Name is required'),
  body('username').trim().isLength({ min: 3 }).withMessage('Username min 3 chars'),
  body('phone').matches(/^\d{10}$/).withMessage('Valid 10-digit phone required'),
  body('email').isEmail().withMessage('Valid email required'),
  body('password').isLength({ min: 6 }).withMessage('Password min 6 chars'),
  body('business_name').trim().notEmpty().withMessage('Business name required'),
  body('business_type').trim().notEmpty().withMessage('Business type required'),
  body('years_in_biz').trim().notEmpty().withMessage('Years in business required'),
  body('pan_number').trim().notEmpty().withMessage('PAN number required'),
  body('state').trim().notEmpty().withMessage('State is required'),
  body('city').trim().notEmpty().withMessage('City is required'),
  body('address').trim().notEmpty().withMessage('Address is required'),
  body('primary_crop').trim().notEmpty().withMessage('Primary commodity required'),
  body('dealer_category').trim().notEmpty().withMessage('Dealer category required'),
  body('annual_turnover').trim().notEmpty().withMessage('Annual turnover required'),
  body('trade_volume').isInt({ gt: 0 }).withMessage('Trade volume must be > 0'),
  body('mandi_name').trim().notEmpty().withMessage('Mandi name required'),
  body('bank_name').trim().notEmpty().withMessage('Bank name required'),
  body('account_type').trim().notEmpty().withMessage('Account type required'),
  body('buying_from').trim().notEmpty().withMessage('Buying source required'),
  body('delivery_pref').trim().notEmpty().withMessage('Delivery preference required'),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ success: false, errors: errors.array() });
  }

  const {
    name, username, phone, email, password,
    business_name, business_type, years_in_biz, gst_number, pan_number, apmc_licence,
    state, city, address,
    primary_crop, other_crops, dealer_category, annual_turnover, trade_volume, storage_cap, mandi_name,
    bank_name, account_type, payment_modes, buying_from, source_state, delivery_pref, website, about
  } = req.body;

  try {
    const [existing] = await db.query(
      'SELECT id FROM dealers WHERE username = ? OR email = ?',
      [username, email]
    );
    if (existing.length > 0) {
      return res.status(409).json({ success: false, message: 'Username or email already exists' });
    }

    const password_hash = await bcrypt.hash(password, 12);

    const [result] = await db.query(
      `INSERT INTO dealers
        (name, username, phone, email, password_hash,
         business_name, business_type, years_in_biz, gst_number, pan_number, apmc_licence,
         state, city, address,
         primary_crop, other_crops, dealer_category, annual_turnover, trade_volume, storage_cap, mandi_name,
         bank_name, account_type, payment_modes, buying_from, source_state, delivery_pref, website, about)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [
        name, username, phone, email, password_hash,
        business_name, business_type, years_in_biz, gst_number || null, pan_number, apmc_licence || null,
        state, city, address,
        primary_crop, other_crops || null, dealer_category, annual_turnover, trade_volume, storage_cap || null, mandi_name,
        bank_name, account_type, payment_modes || null, buying_from, source_state || null, delivery_pref, website || null, about || null
      ]
    );

    const token = jwt.sign(
      { id: result.insertId, username, userType: 'dealer' },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    const [newRow] = await db.query('SELECT * FROM dealers WHERE id = ?', [result.insertId]);
    const fullUser = sanitize(newRow[0]);

    return res.status(201).json({
      success: true,
      message: 'Dealer registered successfully',
      token,
      user: { ...fullUser, userType: 'dealer' }
    });

  } catch (err) {
    console.error('Dealer signup error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  POST /api/dealer/login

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
      'SELECT * FROM dealers WHERE username = ?',
      [username]
    );

    if (rows.length === 0) {
      return res.status(401).json({ success: false, message: 'Invalid username or password' });
    }

    const dealer = rows[0];
    const match  = await bcrypt.compare(password, dealer.password_hash);

    if (!match) {
      return res.status(401).json({ success: false, message: 'Invalid username or password' });
    }

    const ip = req.ip || req.headers['x-forwarded-for'] || '';
    await db.query(
      'INSERT INTO login_logs (user_type, user_id, username, ip_address) VALUES (?, ?, ?, ?)',
      ['dealer', dealer.id, dealer.username, ip]
    );

    const token = jwt.sign(
      { id: dealer.id, username: dealer.username, userType: 'dealer' },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    return res.json({
      success: true,
      message: 'Login successful',
      token,
      user: { ...sanitize(dealer), userType: 'dealer' }
    });

  } catch (err) {
    console.error('Dealer login error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  GET /api/dealer/profile  (protected)

router.get('/profile', auth, async (req, res) => {
  if (req.user.userType !== 'dealer') {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }
  try {
    const [rows] = await db.query('SELECT * FROM dealers WHERE id = ?', [req.user.id]);
    if (rows.length === 0) return res.status(404).json({ success: false, message: 'Not found' });
    return res.json({ success: true, user: sanitize(rows[0]) });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  PUT /api/dealer/update  (protected)

router.put('/update', auth, async (req, res) => {
  if (req.user.userType !== 'dealer') {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }

  const {
    name, phone, email,
    business_name, business_type,
    state, city, address,
    primary_crop, dealer_category, annual_turnover,
    buying_from, delivery_pref, website, about
  } = req.body;

  if (!name || !name.trim()) {
    return res.status(400).json({ success: false, message: 'Name is required' });
  }
  if (!email || !email.includes('@')) {
    return res.status(400).json({ success: false, message: 'Valid email is required' });
  }
  if (phone && !/^\d{10}$/.test(phone)) {
    return res.status(400).json({ success: false, message: 'Valid 10-digit phone required' });
  }

  try {
    const [emailCheck] = await db.query(
      'SELECT id FROM dealers WHERE email = ? AND id != ?',
      [email, req.user.id]
    );
    if (emailCheck.length > 0) {
      return res.status(409).json({ success: false, message: 'Email already in use by another account' });
    }

    await db.query(
      `UPDATE dealers SET
        name            = ?,
        phone           = ?,
        email           = ?,
        business_name   = ?,
        business_type   = ?,
        state           = ?,
        city            = ?,
        address         = ?,
        primary_crop    = ?,
        dealer_category = ?,
        annual_turnover = ?,
        buying_from     = ?,
        delivery_pref   = ?,
        website         = ?,
        about           = ?,
        updated_at      = NOW()
       WHERE id = ?`,
      [
        name.trim(),
        phone           || null,
        email.trim(),
        business_name   || null,
        business_type   || null,
        state           || null,
        city            || null,
        address         || null,
        primary_crop    || null,
        dealer_category || null,
        annual_turnover || null,
        buying_from     || null,
        delivery_pref   || null,
        website         || null,
        about           || null,
        req.user.id
      ]
    );

    const [updated] = await db.query('SELECT * FROM dealers WHERE id = ?', [req.user.id]);
    const fullUser  = sanitize(updated[0]);

    console.log(`Dealer profile updated: ${req.user.username}`);

    return res.json({
      success: true,
      message: 'Profile updated successfully',
      user: { ...fullUser, userType: 'dealer' }
    });

  } catch (err) {
    console.error('Dealer update error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  GET /api/dealer/check-username/:username

router.get('/check-username/:username', async (req, res) => {
  const [rows] = await db.query(
    'SELECT id FROM dealers WHERE username = ?',
    [req.params.username]
  );
  res.json({ available: rows.length === 0 });
});

//  GET /api/dealer/bookings   ← NEW
//  Used by the dealer's "Track My Deliveries" overlay.
//  Returns all transport bookings created by this dealer,
//  including the transporter's phone number, ordered newest first.

router.get('/bookings', auth, async (req, res) => {
  if (req.user.userType !== 'dealer') {
    return res.status(403).json({
      success: false,
      message: 'Access denied. Dealer login required.',
    });
  }

  try {
    const [bookings] = await db.query(
      `SELECT
         b.id,
         b.dealer_id,
         b.dealer_name,
         b.dealer_phone,
         b.dealer_username,
         b.transporter_id,
         b.transporter_name,
         b.transporter_username,
         t.phone          AS transporter_phone,
         b.pickup_location,
         b.delivery_location,
         b.distance_km,
         b.crop_type,
         b.quantity_quintals,
         b.pickup_date,
         b.fare_amount,
         b.notes,
         b.status,
         b.delivered_at,
         b.created_at,
         b.updated_at
       FROM bookings b
       LEFT JOIN transporters t ON b.transporter_id = t.id
       WHERE b.dealer_id = ?
       ORDER BY b.created_at DESC`,
      [req.user.id]
    );

    return res.json({
      success:  true,
      bookings: bookings,
      total:    bookings.length,
    });
  } catch (err) {
    console.error('Dealer bookings fetch error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  POST /api/dealer/deals  — Dealer posts a new deal

router.post('/deals', auth, async (req, res) => {
  if (req.user.userType !== 'dealer') {
    return res.status(403).json({ success: false, message: 'Only dealers can post deals' });
  }

  const {
    id: deal_ref, crop, grade, variety,
    qty, unit, price, priceUnit: price_unit, negotiable,
    state, city, delivery, srcStates: src_states,
    deadline, contact, notes,
    dealerName: dealer_name, dealerPhone: dealer_phone,
    dealerCity: dealer_city, dealerState: dealer_state
  } = req.body;

  if (!deal_ref || !crop || !grade || !qty || !price || !state || !city) {
    return res.status(400).json({ success: false, message: 'crop, grade, qty, price, state and city are required' });
  }
  if (parseFloat(price) <= 0) {
    return res.status(400).json({ success: false, message: 'Price must be greater than 0' });
  }
  if (parseFloat(qty) <= 0) {
    return res.status(400).json({ success: false, message: 'Quantity must be greater than 0' });
  }

  try {
    const [result] = await db.query(
      `INSERT INTO dealer_posted_deals
        (deal_ref, dealer_id, dealer_name, dealer_phone, dealer_city, dealer_state,
         crop, grade, variety,
         qty, unit, price, price_unit, negotiable,
         state, city, delivery, src_states,
         deadline, contact, notes)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [
        deal_ref,
        req.user.id,
        dealer_name   || null,
        dealer_phone  || null,
        dealer_city   || null,
        dealer_state  || null,
        crop.trim(),
        grade.trim(),
        variety       || null,
        parseFloat(qty),
        unit          || 'Quintal',
        parseFloat(price),
        price_unit    || 'Per Quintal',
        negotiable    || 'Yes',
        state.trim(),
        city.trim(),
        delivery      || 'Self-pickup',
        src_states    || 'Any',
        deadline      || null,
        contact       || null,
        notes         || null
      ]
    );

    const [rows] = await db.query(
      `SELECT dpd.*, d.username AS dealer_username, d.email AS dealer_email
       FROM dealer_posted_deals dpd
       JOIN dealers d ON dpd.dealer_id = d.id
       WHERE dpd.id = ?`,
      [result.insertId]
    );

    console.log(`Deal posted by dealer ${req.user.username}: ${crop} @ Rs${price}/${unit}`);
    return res.status(201).json({ success: true, message: 'Deal posted successfully', deal: rows[0] });

  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ success: false, message: 'This deal has already been posted' });
    }
    console.error('Dealer deal post error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  GET /api/dealer/deals  — All active deals (farmers browse)
//  Query params: ?crop=Wheat&state=Punjab&grade=A

router.get('/deals', async (req, res) => {
  try {
    const { crop, state, grade } = req.query;
    let query = `
      SELECT dpd.*,
             d.username AS dealer_username, d.email AS dealer_email
      FROM dealer_posted_deals dpd
      JOIN dealers d ON dpd.dealer_id = d.id
      WHERE dpd.status = 'active'
        AND (dpd.deadline IS NULL OR dpd.deadline >= CURDATE())`;
    const params = [];

    if (crop)  { query += ' AND dpd.crop  LIKE ?'; params.push('%' + crop  + '%'); }
    if (state) { query += ' AND dpd.state LIKE ?'; params.push('%' + state + '%'); }
    if (grade) { query += ' AND dpd.grade LIKE ?'; params.push('%' + grade + '%'); }

    query += ' ORDER BY dpd.posted_at DESC';

    const [deals] = await db.query(query, params);
    return res.json({ success: true, deals });

  } catch (err) {
    console.error('Dealer deals fetch error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  GET /api/dealer/my-deals  — Dealer sees their own posted deals

router.get('/my-deals', auth, async (req, res) => {
  if (req.user.userType !== 'dealer') {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }
  try {
    const [deals] = await db.query(
      `SELECT * FROM dealer_posted_deals
       WHERE dealer_id = ?
       ORDER BY posted_at DESC`,
      [req.user.id]
    );
    return res.json({ success: true, deals });
  } catch (err) {
    console.error('My deals error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  PUT /api/dealer/deals/:id/close  — Dealer closes their deal

router.put('/deals/:id/close', auth, async (req, res) => {
  if (req.user.userType !== 'dealer') {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }
  try {
    const [rows] = await db.query(
      'SELECT id FROM dealer_posted_deals WHERE id = ? AND dealer_id = ?',
      [req.params.id, req.user.id]
    );
    if (rows.length === 0) {
      return res.status(404).json({ success: false, message: 'Deal not found' });
    }
    const newStatus = req.body.status === 'expired' ? 'expired' : 'closed';
    await db.query(
      'UPDATE dealer_posted_deals SET status = ?, updated_at = NOW() WHERE id = ?',
      [newStatus, req.params.id]
    );
    return res.json({ success: true, message: `Deal marked as ${newStatus}` });
  } catch (err) {
    console.error('Close deal error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  POST /api/dealer/deals/:id/interest  — Farmer expresses interest

router.post('/deals/:id/interest', auth, async (req, res) => {
  if (req.user.userType !== 'farmer') {
    return res.status(403).json({ success: false, message: 'Only farmers can express interest' });
  }
  try {
    const [dealRows] = await db.query(
      `SELECT * FROM dealer_posted_deals
       WHERE id = ? AND status = 'active'
         AND (deadline IS NULL OR deadline >= CURDATE())`,
      [req.params.id]
    );
    if (dealRows.length === 0) {
      return res.status(404).json({ success: false, message: 'Deal not found or no longer active' });
    }

    console.log(`Farmer ${req.user.username} interested in dealer deal #${req.params.id}`);
    return res.status(201).json({ success: true, message: 'Interest noted! The dealer will contact you.' });

  } catch (err) {
    console.error('Dealer deal interest error:', err);
    return res.status(500).json({ success: false, message: 'Server error' });
  }
});

//  DELETE /api/dealer/deals/:id/interest  — Farmer withdraws interest

router.delete('/deals/:id/interest', auth, async (req, res) => {
  if (req.user.userType !== 'farmer') {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }
  console.log(`Farmer ${req.user.username} withdrew interest from dealer deal #${req.params.id}`);
  return res.json({ success: true, message: 'Interest withdrawn' });
});

module.exports = router;