const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { body, validationResult } = require("express-validator");
const db = require("../db");
const auth = require("../middleware/auth");

const router = express.Router();

//  HELPER — strip password_hash before sending user object to client

function sanitize(row) {
  if (!row) return null;
  const { password_hash, ...safe } = row;
  return safe;
}

//  POST /api/transporter/signup

router.post(
  "/signup",
  [
    body("name").trim().notEmpty().withMessage("Name is required"),
    body("username")
      .trim()
      .isLength({ min: 3 })
      .withMessage("Username min 3 chars"),
    body("phone")
      .matches(/^\d{10}$/)
      .withMessage("Valid 10-digit phone required"),
    body("email").isEmail().withMessage("Valid email required"),
    body("password").isLength({ min: 6 }).withMessage("Password min 6 chars"),
    body("age").isInt({ min: 18, max: 70 }).withMessage("Age must be 18 to 70"),
    body("gender")
      .isIn(["Male", "Female", "Other"])
      .withMessage("Invalid gender"),
    body("state").trim().notEmpty().withMessage("State is required"),
    body("city").trim().notEmpty().withMessage("City is required"),
    body("service_zones")
      .trim()
      .notEmpty()
      .withMessage("Service zones required"),
    body("vehicle_reg")
      .trim()
      .notEmpty()
      .withMessage("Vehicle registration required"),
    body("vehicle_type").trim().notEmpty().withMessage("Vehicle type required"),
    body("load_capacity")
      .isFloat({ gt: 0 })
      .withMessage("Load capacity must be greater than 0"),
    body("licence_no").trim().notEmpty().withMessage("Licence number required"),
    body("licence_type").trim().notEmpty().withMessage("Licence type required"),
    body("aadhar_pan").trim().notEmpty().withMessage("Aadhar or PAN required"),
    body("experience").trim().notEmpty().withMessage("Experience required"),
    body("availability").trim().notEmpty().withMessage("Availability required"),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ success: false, errors: errors.array() });
    }

    const {
      name,
      username,
      phone,
      email,
      password,
      age,
      gender,
      state,
      city,
      service_zones,
      vehicle_reg,
      vehicle_type,
      load_capacity,
      vehicle_age,
      goods_types,
      licence_no,
      licence_type,
      aadhar_pan,
      insurance_no,
      experience,
      availability,
      rate_per_km,
      about,
    } = req.body;

    try {
      const [existing] = await db.query(
        "SELECT id FROM transporters WHERE username = ? OR email = ?",
        [username, email],
      );
      if (existing.length > 0) {
        return res.status(409).json({
          success: false,
          message: "Username or email already exists",
        });
      }

      const password_hash = await bcrypt.hash(password, 12);

      const [result] = await db.query(
        `INSERT INTO transporters
          (name, username, phone, email, password_hash,
           age, gender, state, city, service_zones,
           vehicle_reg, vehicle_type, load_capacity, vehicle_age, goods_types,
           licence_no, licence_type, aadhar_pan, insurance_no,
           experience, availability, rate_per_km, about)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        [
          name,
          username,
          phone,
          email,
          password_hash,
          age,
          gender,
          state,
          city,
          service_zones,
          vehicle_reg,
          vehicle_type,
          load_capacity,
          vehicle_age  || null,
          goods_types  || null,
          licence_no,
          licence_type,
          aadhar_pan,
          insurance_no || null,
          experience,
          availability,
          rate_per_km  || null,
          about        || null,
        ],
      );

      const token = jwt.sign(
        { id: result.insertId, username, userType: "transporter" },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRES_IN || "7d" },
      );

      const [newRow] = await db.query(
        "SELECT * FROM transporters WHERE id = ?",
        [result.insertId],
      );
      const fullUser = sanitize(newRow[0]);

      return res.status(201).json({
        success: true,
        message: "Transporter registered successfully",
        token,
        user: { ...fullUser, userType: "transporter" },
      });
    } catch (err) {
      console.error("Transporter signup error:", err);
      return res.status(500).json({ success: false, message: "Server error" });
    }
  },
);
//  POST /api/transporter/login

router.post(
  "/login",
  [
    body("username").trim().notEmpty().withMessage("Username is required"),
    body("password").notEmpty().withMessage("Password is required"),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ success: false, errors: errors.array() });
    }

    const { username, password } = req.body;

    try {
      const [rows] = await db.query(
        "SELECT * FROM transporters WHERE username = ?",
        [username],
      );

      if (rows.length === 0) {
        return res
          .status(401)
          .json({ success: false, message: "Invalid username or password" });
      }

      const transporter = rows[0];
      const match = await bcrypt.compare(password, transporter.password_hash);

      if (!match) {
        return res
          .status(401)
          .json({ success: false, message: "Invalid username or password" });
      }

      const ip = req.ip || req.headers["x-forwarded-for"] || "";
      await db.query(
        "INSERT INTO login_logs (user_type, user_id, username, ip_address) VALUES (?, ?, ?, ?)",
        ["transporter", transporter.id, transporter.username, ip],
      );

      const token = jwt.sign(
        {
          id:       transporter.id,
          username: transporter.username,
          userType: "transporter",
        },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRES_IN || "7d" },
      );

      return res.json({
        success: true,
        message: "Login successful",
        token,
        user: { ...sanitize(transporter), userType: "transporter" },
      });
    } catch (err) {
      console.error("Transporter login error:", err);
      return res.status(500).json({ success: false, message: "Server error" });
    }
  },
);


//  GET /api/transporter/profile  (protected — transporter only)

router.get("/profile", auth, async (req, res) => {
  if (req.user.userType !== "transporter") {
    return res.status(403).json({ success: false, message: "Access denied" });
  }
  try {
    const [rows] = await db.query(
      "SELECT * FROM transporters WHERE id = ?",
      [req.user.id],
    );
    if (rows.length === 0) {
      return res.status(404).json({ success: false, message: "Not found" });
    }
    return res.json({ success: true, user: sanitize(rows[0]) });
  } catch (err) {
    console.error("Transporter profile error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});


//  PUT /api/transporter/update  (protected — transporter only)

router.put("/update", auth, async (req, res) => {
  if (req.user.userType !== "transporter") {
    return res.status(403).json({ success: false, message: "Access denied" });
  }

  const {
    name,
    phone,
    email,
    age,
    gender,
    state,
    city,
    service_zones,
    vehicle_reg,
    vehicle_type,
    load_capacity,
    experience,
    availability,
    rate_per_km,
    about,
  } = req.body;

  if (!name || !name.trim()) {
    return res
      .status(400)
      .json({ success: false, message: "Name is required" });
  }
  if (!email || !email.includes("@")) {
    return res
      .status(400)
      .json({ success: false, message: "Valid email is required" });
  }
  if (phone && !/^\d{10}$/.test(phone)) {
    return res
      .status(400)
      .json({ success: false, message: "Valid 10-digit phone required" });
  }

  try {
    const [emailCheck] = await db.query(
      "SELECT id FROM transporters WHERE email = ? AND id != ?",
      [email, req.user.id],
    );
    if (emailCheck.length > 0) {
      return res.status(409).json({
        success: false,
        message: "Email already in use by another account",
      });
    }

    await db.query(
      `UPDATE transporters SET
          name          = ?,
          phone         = ?,
          email         = ?,
          age           = ?,
          gender        = ?,
          state         = ?,
          city          = ?,
          service_zones = ?,
          vehicle_reg   = ?,
          vehicle_type  = ?,
          load_capacity = ?,
          experience    = ?,
          availability  = ?,
          rate_per_km   = ?,
          about         = ?,
          updated_at    = NOW()
         WHERE id = ?`,
      [
        name.trim(),
        phone         || null,
        email.trim(),
        age           || null,
        gender        || null,
        state         || null,
        city          || null,
        service_zones || null,
        vehicle_reg   || null,
        vehicle_type  || null,
        load_capacity || null,
        experience    || null,
        availability  || null,
        rate_per_km   || null,
        about         || null,
        req.user.id,
      ],
    );

    const [updated] = await db.query(
      "SELECT * FROM transporters WHERE id = ?",
      [req.user.id],
    );
    const fullUser = sanitize(updated[0]);

    console.log(`Transporter profile updated: ${req.user.username}`);
    return res.json({
      success: true,
      message: "Profile updated successfully",
      user: { ...fullUser, userType: "transporter" },
    });
  } catch (err) {
    console.error("Transporter update error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});


//  GET /api/transporter/check-username/:username

router.get("/check-username/:username", async (req, res) => {
  try {
    const [rows] = await db.query(
      "SELECT id FROM transporters WHERE username = ?",
      [req.params.username],
    );
    return res.json({ available: rows.length === 0 });
  } catch (err) {
    console.error("Check-username error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});


//  GET /api/transporter/list
//  Returns ALL registered transporters (no auth required).

router.get("/list", async (req, res) => {
  const { state, city, vehicle_type } = req.query;

  try {
    let sql      = "SELECT * FROM transporters WHERE 1=1";
    const params = [];

    if (state && state.trim()) {
      sql += " AND state = ?";
      params.push(state.trim());
    }
    if (city && city.trim()) {
      sql += " AND city = ?";
      params.push(city.trim());
    }
    if (vehicle_type && vehicle_type.trim()) {
      sql += " AND vehicle_type = ?";
      params.push(vehicle_type.trim());
    }

    sql += " ORDER BY created_at DESC";

    const [rows] = await db.query(sql, params);

    return res.json({
      success: true,
      transporters: rows.map((r) => {
        const { password_hash, ...safe } = r;
        return safe;
      }),
      total: rows.length,
    });
  } catch (err) {
    console.error("Transporter list error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});


//  GET /api/transporter/bookings   ← NEW
//  Used by the transporter's "My Deliveries" overlay.
//  Returns all bookings assigned to the logged-in transporter,
//  ordered newest first. Does NOT mark notifications as read
//  (that only happens when /my-bookings is called from the
//  full My Bookings page).

router.get("/bookings", auth, async (req, res) => {
  if (req.user.userType !== "transporter") {
    return res.status(403).json({
      success: false,
      message: "Access denied. Transporter login required.",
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
       WHERE b.transporter_id = ?
       ORDER BY b.created_at DESC`,
      [req.user.id],
    );

    return res.json({
      success:  true,
      bookings: bookings,
      total:    bookings.length,
    });
  } catch (err) {
    console.error("Transporter bookings fetch error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});


//  GET /api/transporter/my-bookings  (protected — transporter only)
//  Returns all bookings + unread count. Marks all notifications
//  as read after fetching so the dashboard badge clears.

router.get("/my-bookings", auth, async (req, res) => {
  if (req.user.userType !== "transporter") {
    return res.status(403).json({ success: false, message: "Access denied" });
  }

  try {
    const [bookings] = await db.query(
      `SELECT
         b.id,
         b.dealer_name,
         b.dealer_phone,
         b.dealer_username,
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
         COALESCE(n.is_read, 1) AS notif_read
       FROM bookings b
       LEFT JOIN transporter_notifications n
         ON n.booking_id = b.id AND n.transporter_id = ?
       WHERE b.transporter_id = ?
       ORDER BY b.created_at DESC`,
      [req.user.id, req.user.id],
    );

    // Capture unread count BEFORE marking as read
    const [countRows] = await db.query(
      `SELECT COUNT(*) AS unread_count
       FROM transporter_notifications
       WHERE transporter_id = ? AND is_read = 0`,
      [req.user.id],
    );
    const unreadCount = countRows[0].unread_count;

    // Mark all notifications as read — transporter has now viewed them
    await db.query(
      "UPDATE transporter_notifications SET is_read = 1 WHERE transporter_id = ?",
      [req.user.id],
    );

    return res.json({
      success:      true,
      bookings:     bookings,
      unread_count: unreadCount,
    });
  } catch (err) {
    console.error("My bookings error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});


//  GET /api/transporter/unread-count  (protected — transporter only)
//  Lightweight polling endpoint for the badge on the dashboard.
//  Called every 60 s; does NOT mark notifications as read.

router.get("/unread-count", auth, async (req, res) => {
  if (req.user.userType !== "transporter") {
    return res.status(403).json({ success: false, message: "Access denied" });
  }
  try {
    const [rows] = await db.query(
      `SELECT COUNT(*) AS unread_count
       FROM transporter_notifications
       WHERE transporter_id = ? AND is_read = 0`,
      [req.user.id],
    );
    return res.json({ success: true, unread_count: rows[0].unread_count });
  } catch (err) {
    console.error("Unread count error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});


//  POST /api/transporter/booking/create
//  Called by a logged-in DEALER to book a transporter.
//  NOTE: This route must be declared BEFORE /booking/:id/status
//  so that Express matches "create" literally and not as an :id param.

router.post("/booking/create", async (req, res) => {

  // Step 1: Read and validate the Bearer token 
  const authHeader = req.headers["authorization"];

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      success: false,
      message: "Access denied. No token provided.",
    });
  }

  const rawToken = authHeader.split(" ")[1];

  if (!rawToken || rawToken === "null" || rawToken === "undefined") {
    return res.status(401).json({
      success: false,
      message: "Session expired. Please sign out and sign in again.",
    });
  }

  let decoded;
  try {
    decoded = jwt.verify(rawToken, process.env.JWT_SECRET);
  } catch (err) {
    console.error(
      "Booking create — token verification failed:",
      err.name,
      err.message,
    );
    console.error(
      "Token prefix (first 20 chars):",
      rawToken ? rawToken.substring(0, 20) : "EMPTY",
    );
    console.error("JWT_SECRET present:", !!process.env.JWT_SECRET);

    if (err.name === "TokenExpiredError") {
      return res.status(401).json({
        success: false,
        message: "Your session has expired. Please sign out and sign in again.",
        reason: "expired",
      });
    }
    return res.status(401).json({
      success: false,
      message: "Invalid token. Please sign out and sign in again.",
      reason: "invalid",
    });
  }

  // Reject transporter tokens — only dealers may create bookings
  if (decoded.userType === "transporter") {
    return res.status(403).json({
      success: false,
      message: "Transporters cannot create bookings. Please use a dealer account.",
    });
  }

  // ── Step 2: Validate the request body 
  const {
    transporter_id,
    transporter_username,
    transporter_name,
    dealer_name,
    dealer_phone,
    dealer_username,
    pickup_location,
    delivery_location,
    distance_km,
    crop_type,
    quantity_quintals,
    pickup_date,
    fare_amount,
    notes,
  } = req.body;

  if (!transporter_id) {
    return res
      .status(400)
      .json({ success: false, message: "transporter_id is required" });
  }
  if (!pickup_location || !delivery_location) {
    return res.status(400).json({
      success: false,
      message: "Pickup and delivery locations are required",
    });
  }
  if (!crop_type) {
    return res
      .status(400)
      .json({ success: false, message: "Crop type is required" });
  }
  if (!quantity_quintals || parseFloat(quantity_quintals) <= 0) {
    return res
      .status(400)
      .json({ success: false, message: "Valid quantity is required" });
  }
  if (!distance_km || parseFloat(distance_km) <= 0) {
    return res.status(400).json({
      success: false,
      message: "Distance is required to calculate fare",
    });
  }
  if (!pickup_date) {
    return res
      .status(400)
      .json({ success: false, message: "Pickup date is required" });
  }
  if (!fare_amount || parseFloat(fare_amount) <= 0) {
    return res
      .status(400)
      .json({ success: false, message: "Fare amount is required" });
  }

  try {
    // Step 3: Verify the transporter exists 
    const [tRows] = await db.query(
      "SELECT id, name FROM transporters WHERE id = ?",
      [transporter_id],
    );
    if (tRows.length === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Transporter not found" });
    }

    // Step 4: Verify the dealer exists 
    const [dRows] = await db.query(
      "SELECT id FROM dealers WHERE id = ?",
      [decoded.id],
    );
    if (dRows.length === 0) {
      return res.status(403).json({
        success: false,
        message:
          "Your dealer account could not be verified. Please sign out and sign in again.",
      });
    }

    // Step 5: Insert the booking row 
    const [result] = await db.query(
      `INSERT INTO bookings
         (transporter_id, transporter_username, transporter_name,
          dealer_id, dealer_name, dealer_phone, dealer_username,
          pickup_location, delivery_location, distance_km,
          crop_type, quantity_quintals, pickup_date,
          fare_amount, notes, status)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'booked')`,
      [
        transporter_id,
        transporter_username || null,
        transporter_name     || null,
        decoded.id,
        dealer_name          || null,
        dealer_phone         || null,
        dealer_username      || null,
        pickup_location,
        delivery_location,
        parseFloat(distance_km),
        crop_type,
        parseFloat(quantity_quintals),
        pickup_date,
        parseFloat(fare_amount),
        notes || null,
      ],
    );

    const bookingId = result.insertId;

    // Step 6: Create a notification for the transporter 
    const notifMessage =
      `New booking from dealer "${dealer_name || "Unknown"}" ` +
      `(Phone: ${dealer_phone || "N/A"}): ` +
      `${crop_type} — ${quantity_quintals} Quintals, ` +
      `${pickup_location} → ${delivery_location}, ` +
      `${distance_km} km, Pickup on ${pickup_date}, ` +
      `Estimated Fare: Rs ${Number(fare_amount).toLocaleString("en-IN")}.` +
      (notes ? ` Note: ${notes}` : "");

    await db.query(
      `INSERT INTO transporter_notifications
         (transporter_id, booking_id, message, is_read)
       VALUES (?, ?, ?, 0)`,
      [transporter_id, bookingId, notifMessage],
    );

    console.log(
      `Booking BK${bookingId} created by dealer ID ${decoded.id} — transporter ID ${transporter_id} notified`,
    );

    return res.status(201).json({
      success:    true,
      message:    "Booking confirmed and transporter notified",
      booking_id: "BK" + bookingId,
    });
  } catch (err) {
    console.error("Booking create error:", err);

    // Foreign key constraint failure
    if (err.code === "ER_NO_REFERENCED_ROW_2" || err.errno === 1452) {
      return res.status(400).json({
        success: false,
        message:
          "Booking failed: dealer or transporter record not found. Please sign out and sign in again.",
      });
    }

    return res.status(500).json({ success: false, message: "Server error" });
  }
});

//  PUT /api/transporter/booking/delivered
//  Legacy endpoint — marks a booking as delivered by booking_id
//  sent in the request body. Kept for backward compatibility.
//  NOTE: Must be declared BEFORE /booking/:id/status so Express
//  matches the literal path "delivered" first.

router.put("/booking/delivered", auth, async (req, res) => {
  const { booking_id } = req.body;

  if (!booking_id) {
    return res
      .status(400)
      .json({ success: false, message: "booking_id is required" });
  }

  // Accept both "BK123" and plain "123"
  const numericId = String(booking_id).replace(/^BK/i, "");

  try {
    const [rows] = await db.query(
      "SELECT id, dealer_id, status FROM bookings WHERE id = ?",
      [numericId],
    );
    if (rows.length === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Booking not found" });
    }
    if (rows[0].status === "delivered") {
      return res.json({
        success: true,
        message: "Already marked as delivered",
      });
    }

    await db.query(
      `UPDATE bookings
         SET status = 'delivered', delivered_at = NOW(), updated_at = NOW()
       WHERE id = ?`,
      [numericId],
    );

    console.log(`Booking BK${numericId} marked as delivered`);
    return res.json({ success: true, message: "Booking marked as delivered" });
  } catch (err) {
    console.error("Booking delivered error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});

//  PUT /api/transporter/booking/:id/status   ← NEW
//  Called by the transporter from the "My Deliveries" overlay to
//  update a booking's status (e.g. booked → active → in_transit → delivered).
//  Only the transporter who owns the booking may change its status.

router.put("/booking/:id/status", auth, async (req, res) => {
  if (req.user.userType !== "transporter") {
    return res.status(403).json({
      success: false,
      message: "Access denied. Transporter login required.",
    });
  }

  const bookingId = String(req.params.id).replace(/^BK/i, "");
  const { status } = req.body;

  // Allowed status values the transporter can set
  const ALLOWED_STATUSES = ["active", "in_transit", "delivered", "cancelled"];

  if (!status || !ALLOWED_STATUSES.includes(status.toLowerCase())) {
    return res.status(400).json({
      success: false,
      message: `Invalid status. Allowed values: ${ALLOWED_STATUSES.join(", ")}`,
    });
  }

  const newStatus = status.toLowerCase();

  try {
    // Verify the booking exists and belongs to this transporter
    const [rows] = await db.query(
      "SELECT id, transporter_id, status FROM bookings WHERE id = ?",
      [bookingId],
    );

    if (rows.length === 0) {
      return res
        .status(404)
        .json({ success: false, message: "Booking not found" });
    }

    if (rows[0].transporter_id !== req.user.id) {
      return res.status(403).json({
        success: false,
        message: "You are not authorised to update this booking",
      });
    }

    const currentStatus = rows[0].status;

    // Prevent changing a booking that is already delivered or cancelled
    if (currentStatus === "delivered" || currentStatus === "cancelled") {
      return res.status(400).json({
        success: false,
        message: `Cannot change status of a booking that is already '${currentStatus}'`,
      });
    }

    // Set delivered_at timestamp only when marking as delivered
    if (newStatus === "delivered") {
      await db.query(
        `UPDATE bookings
           SET status = 'delivered', delivered_at = NOW(), updated_at = NOW()
         WHERE id = ?`,
        [bookingId],
      );
    } else {
      await db.query(
        `UPDATE bookings
           SET status = ?, updated_at = NOW()
         WHERE id = ?`,
        [newStatus, bookingId],
      );
    }

    console.log(
      `Booking BK${bookingId} status updated to '${newStatus}' by transporter ${req.user.username}`,
    );

    return res.json({
      success:    true,
      message:    `Booking #${bookingId} status updated to '${newStatus}'`,
      booking_id: bookingId,
      new_status: newStatus,
    });
  } catch (err) {
    console.error("Booking status update error:", err);
    return res.status(500).json({ success: false, message: "Server error" });
  }
});

module.exports = router;