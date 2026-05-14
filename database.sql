CREATE DATABASE IF NOT EXISTS kisan_setu
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE kisan_setu;

--  FARMERS

CREATE TABLE IF NOT EXISTS farmers (
  id              INT AUTO_INCREMENT PRIMARY KEY,
  name            VARCHAR(120)  NOT NULL,
  username        VARCHAR(60)   NOT NULL UNIQUE,
  email           VARCHAR(150)  NOT NULL UNIQUE,
  password_hash   VARCHAR(255)  NOT NULL,
  age             TINYINT UNSIGNED,
  gender          ENUM('Male','Female','Other'),
  state           VARCHAR(80),
  farmer_category VARCHAR(80),
  annual_income   VARCHAR(60),
  land_size       DECIMAL(8,2)  COMMENT 'in acres',
  crop_type       VARCHAR(80),
  farming_type    VARCHAR(80),
  created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


--  TRANSPORTERS

CREATE TABLE IF NOT EXISTS transporters (
  id              INT AUTO_INCREMENT PRIMARY KEY,
  name            VARCHAR(120)  NOT NULL,
  username        VARCHAR(60)   NOT NULL UNIQUE,
  phone           VARCHAR(15)   NOT NULL,
  email           VARCHAR(150)  NOT NULL UNIQUE,
  password_hash   VARCHAR(255)  NOT NULL,
  age             TINYINT UNSIGNED,
  gender          ENUM('Male','Female','Other'),
  state           VARCHAR(80),
  city            VARCHAR(80),
  service_zones   VARCHAR(255),
  vehicle_reg     VARCHAR(30),
  vehicle_type    VARCHAR(80),
  load_capacity   DECIMAL(6,2)  COMMENT 'in tonnes',
  vehicle_age     TINYINT UNSIGNED,
  goods_types     TEXT,
  licence_no      VARCHAR(40),
  licence_type    VARCHAR(80),
  aadhar_pan      VARCHAR(20),
  insurance_no    VARCHAR(40),
  experience      VARCHAR(40),
  availability    VARCHAR(60),
  rate_per_km     DECIMAL(6,2),
  about           TEXT,
  created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


--  DEALERS

CREATE TABLE IF NOT EXISTS dealers (
  id              INT AUTO_INCREMENT PRIMARY KEY,
  name            VARCHAR(120)  NOT NULL,
  username        VARCHAR(60)   NOT NULL UNIQUE,
  phone           VARCHAR(15)   NOT NULL,
  email           VARCHAR(150)  NOT NULL UNIQUE,
  password_hash   VARCHAR(255)  NOT NULL,
  business_name   VARCHAR(150),
  business_type   VARCHAR(80),
  years_in_biz    VARCHAR(40),
  gst_number      VARCHAR(20),
  pan_number      VARCHAR(12),
  apmc_licence    VARCHAR(40),
  state           VARCHAR(80),
  city            VARCHAR(80),
  address         TEXT,
  primary_crop    VARCHAR(80),
  other_crops     TEXT,
  dealer_category VARCHAR(80),
  annual_turnover VARCHAR(60),
  trade_volume    INT           COMMENT 'quintals per month',
  storage_cap     INT           COMMENT 'tonnes',
  mandi_name      VARCHAR(150),
  bank_name       VARCHAR(100),
  account_type    VARCHAR(40),
  payment_modes   VARCHAR(200),
  buying_from     VARCHAR(100),
  source_state    VARCHAR(100),
  delivery_pref   VARCHAR(100),
  website         VARCHAR(200),
  about           TEXT,
  created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--  LOGIN AUDIT LOG

CREATE TABLE IF NOT EXISTS login_logs (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  user_type   ENUM('farmer','transporter','dealer') NOT NULL,
  user_id     INT NOT NULL,
  username    VARCHAR(60),
  ip_address  VARCHAR(45),
  login_at    DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


--  DEALER POSTED DEALS

CREATE TABLE IF NOT EXISTS dealer_posted_deals (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  deal_ref      VARCHAR(30)   NOT NULL UNIQUE,

  dealer_id     INT           NOT NULL,
  dealer_name   VARCHAR(150),
  dealer_phone  VARCHAR(15),
  dealer_city   VARCHAR(80),
  dealer_state  VARCHAR(80),

  crop          VARCHAR(80)   NOT NULL,
  grade         VARCHAR(60)   NOT NULL,
  variety       VARCHAR(80),

  qty           DECIMAL(10,2) NOT NULL,
  unit          VARCHAR(20)   DEFAULT 'Quintal',
  price         DECIMAL(10,2) NOT NULL,
  price_unit    VARCHAR(30)   DEFAULT 'Per Quintal',
  negotiable    ENUM('Yes','No','Partial') DEFAULT 'Yes',

  state         VARCHAR(80)   NOT NULL,
  city          VARCHAR(80)   NOT NULL,
  delivery      VARCHAR(60)   DEFAULT 'Self-pickup',
  src_states    VARCHAR(200)  DEFAULT 'Any',

  deadline      DATE,
  contact       VARCHAR(15),
  notes         TEXT,

  status        ENUM('active','closed','expired') DEFAULT 'active',
  posted_at     DATETIME      DEFAULT CURRENT_TIMESTAMP,
  updated_at    DATETIME      DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

  FOREIGN KEY (dealer_id) REFERENCES dealers(id) ON DELETE CASCADE,
  INDEX idx_dpd_dealer   (dealer_id),
  INDEX idx_dpd_crop     (crop),
  INDEX idx_dpd_state    (state),
  INDEX idx_dpd_status   (status),
  INDEX idx_dpd_deadline (deadline)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


--  BOOKINGS
--  Created when a dealer books a transporter.
--  Both dealer_id and transporter_id are foreign keys so the
--  records stay consistent.

CREATE TABLE IF NOT EXISTS bookings (
  id                   INT AUTO_INCREMENT PRIMARY KEY,
  transporter_id       INT           NOT NULL,
  transporter_username VARCHAR(100),
  transporter_name     VARCHAR(200),
  dealer_id            INT           NOT NULL,
  dealer_name          VARCHAR(200),
  dealer_phone         VARCHAR(20),
  dealer_username      VARCHAR(100),
  pickup_location      TEXT,
  delivery_location    TEXT,
  distance_km          FLOAT,
  crop_type            VARCHAR(100),
  quantity_quintals    FLOAT,
  pickup_date          DATE,
  fare_amount          DECIMAL(10,2),
  notes                TEXT,
  status               VARCHAR(50)   DEFAULT 'booked',
  delivered_at         DATETIME      DEFAULT NULL,
  created_at           DATETIME      DEFAULT CURRENT_TIMESTAMP,
  updated_at           DATETIME      DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

  FOREIGN KEY (transporter_id) REFERENCES transporters(id) ON DELETE CASCADE,
  FOREIGN KEY (dealer_id)      REFERENCES dealers(id)      ON DELETE CASCADE,
  INDEX idx_bk_transporter (transporter_id),
  INDEX idx_bk_dealer      (dealer_id),
  INDEX idx_bk_status      (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


--  TRANSPORTER NOTIFICATIONS
--  One row per booking — transporter sees these on their dashboard.
--  is_read = 0 → unread (shows badge on dashboard button)
--  is_read = 1 → read (badge cleared after transporter views them)

CREATE TABLE IF NOT EXISTS transporter_notifications (
  id               INT AUTO_INCREMENT PRIMARY KEY,
  transporter_id   INT           NOT NULL,
  booking_id       INT           NOT NULL,
  message          TEXT,
  is_read          TINYINT(1)    DEFAULT 0,
  created_at       DATETIME      DEFAULT CURRENT_TIMESTAMP,

  FOREIGN KEY (transporter_id) REFERENCES transporters(id) ON DELETE CASCADE,
  FOREIGN KEY (booking_id)     REFERENCES bookings(id)     ON DELETE CASCADE,
  INDEX idx_tn_transporter (transporter_id),
  INDEX idx_tn_read        (is_read)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SELECT 'Kisan Setu database ready — all tables created!' AS status;