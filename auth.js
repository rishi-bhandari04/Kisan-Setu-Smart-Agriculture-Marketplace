// middleware/auth.js — JWT verification middleware
const jwt = require('jsonwebtoken');

module.exports = function authMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Access denied. No token provided.' });
  }

  const token = authHeader.split(' ')[1];

  // Guard against literal "null" or "undefined" strings sent from frontend
  if (!token || token === 'null' || token === 'undefined') {
    return res.status(401).json({ success: false, message: 'Access denied. Invalid token.' });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded; // { id, username, userType, iat, exp }
    next();
  } catch (err) {
    console.error('Auth middleware JWT error:', err.message);
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ success: false, message: 'Session expired. Please sign in again.' });
    }
    return res.status(401).json({ success: false, message: 'Invalid or expired token.' });
  }
};