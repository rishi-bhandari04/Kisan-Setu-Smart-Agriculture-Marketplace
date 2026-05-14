-- ═══════════════════════════════════════════════════════════════════
--  Kisan Setu — Deal System Schema + Verification Queries
--  Run this entire file in MySQL Workbench
--  At the end it will show you all stored data automatically
-- ═══════════════════════════════════════════════════════════════════

USE kisan_setu;

-- ─── Drop old tables if they exist ───────────────────────────────
DROP TABLE IF EXISTS deal_responses;
DROP TABLE IF EXISTS deal_interests;
DROP TABLE IF EXISTS deals;

-- ─── DEALS table (posted by FARMERS) ─────────────────────────────
CREATE TABLE IF NOT EXISTS deals (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  farmer_id     INT NOT NULL,
  crop_type     VARCHAR(100) NOT NULL,
  grade         ENUM('A','B','C','Premium','Mixed') NOT NULL DEFAULT 'A',
  quantity      DECIMAL(10,2) NOT NULL    COMMENT 'in Quintals',
  asking_price  DECIMAL(10,2) NOT NULL    COMMENT 'Rs per Quintal',
  state         VARCHAR(100) NOT NULL,
  city          VARCHAR(100) NOT NULL     COMMENT 'City / Area / Village',
  farming_type  VARCHAR(100) DEFAULT NULL,
  description   TEXT DEFAULT NULL,
  status        ENUM('active','closed','sold') NOT NULL DEFAULT 'active',
  created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at    DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (farmer_id) REFERENCES farmers(id) ON DELETE CASCADE
);

-- ─── DEAL INTERESTS table (DEALER shows interest) ─────────────────
CREATE TABLE IF NOT EXISTS deal_interests (
  id         INT AUTO_INCREMENT PRIMARY KEY,
  deal_id    INT NOT NULL,
  dealer_id  INT NOT NULL,
  message    TEXT DEFAULT NULL  COMMENT 'Optional message from dealer to farmer',
  status     ENUM('interested','withdrawn') NOT NULL DEFAULT 'interested',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY unique_dealer_deal (deal_id, dealer_id),
  FOREIGN KEY (deal_id)   REFERENCES deals(id)   ON DELETE CASCADE,
  FOREIGN KEY (dealer_id) REFERENCES dealers(id) ON DELETE CASCADE
);

-- ─── Indexes for fast lookups ─────────────────────────────────────
CREATE INDEX idx_deals_status   ON deals(status);
CREATE INDEX idx_deals_crop     ON deals(crop_type);
CREATE INDEX idx_deals_state    ON deals(state);
CREATE INDEX idx_deals_farmer   ON deals(farmer_id);
CREATE INDEX idx_interests_deal ON deal_interests(deal_id);
CREATE INDEX idx_interests_dlr  ON deal_interests(dealer_id);

-- ═══════════════════════════════════════════════════════════════════
--  VERIFICATION QUERIES — Run after table creation
--  These show you all stored data at a glance
-- ═══════════════════════════════════════════════════════════════════

-- ─── 1. All deals with full farmer details ────────────────────────
SELECT
  d.id                                        AS Deal_ID,
  d.status                                    AS Status,
  f.name                                      AS Farmer_Name,
  f.username                                  AS Farmer_Username,
  f.email                                     AS Farmer_Email,
  f.state                                     AS Farmer_State,
  d.crop_type                                 AS Crop,
  d.grade                                     AS Grade,
  d.quantity                                  AS Quantity_Quintals,
  CONCAT('Rs ', d.asking_price, ' / Qtl')     AS Asking_Price,
  d.city                                      AS Location_City,
  d.state                                     AS Location_State,
  d.farming_type                              AS Farming_Type,
  d.description                               AS Description,
  d.created_at                                AS Posted_On,
  d.updated_at                                AS Last_Updated
FROM deals d
JOIN farmers f ON d.farmer_id = f.id
ORDER BY d.created_at DESC;

-- ─── 2. Active deals only ─────────────────────────────────────────
SELECT
  d.id                                        AS Deal_ID,
  f.name                                      AS Farmer_Name,
  d.crop_type                                 AS Crop,
  d.grade                                     AS Grade,
  d.quantity                                  AS Qty_Quintals,
  CONCAT('Rs ', d.asking_price)               AS Asking_Price,
  d.city                                      AS City,
  d.state                                     AS State,
  d.created_at                                AS Posted_On
FROM deals d
JOIN farmers f ON d.farmer_id = f.id
WHERE d.status = 'active'
ORDER BY d.created_at DESC;

-- ─── 3. Closed deals ─────────────────────────────────────────────
SELECT
  d.id                                        AS Deal_ID,
  f.name                                      AS Farmer_Name,
  d.crop_type                                 AS Crop,
  d.status                                    AS Status,
  CONCAT('Rs ', d.asking_price)               AS Asking_Price,
  d.city                                      AS City,
  d.state                                     AS State,
  d.updated_at                                AS Closed_On
FROM deals d
JOIN farmers f ON d.farmer_id = f.id
WHERE d.status IN ('closed', 'sold')
ORDER BY d.updated_at DESC;

-- ─── 4. All dealer interests with full details ────────────────────
SELECT
  di.id                                       AS Interest_ID,
  d.id                                        AS Deal_ID,
  d.crop_type                                 AS Crop,
  d.grade                                     AS Grade,
  CONCAT('Rs ', d.asking_price, ' / Qtl')     AS Asking_Price,
  d.status                                    AS Deal_Status,
  f.name                                      AS Farmer_Name,
  f.email                                     AS Farmer_Email,
  d.city                                      AS Farmer_City,
  d.state                                     AS Farmer_State,
  dl.business_name                            AS Dealer_Business,
  dl.name                                     AS Dealer_Name,
  dl.phone                                    AS Dealer_Phone,
  dl.email                                    AS Dealer_Email,
  dl.city                                     AS Dealer_City,
  di.message                                  AS Dealer_Message,
  di.status                                   AS Interest_Status,
  di.created_at                               AS Interested_On
FROM deal_interests di
JOIN deals   d  ON di.deal_id   = d.id
JOIN farmers f  ON d.farmer_id  = f.id
JOIN dealers dl ON di.dealer_id = dl.id
ORDER BY di.created_at DESC;

-- ─── 5. Summary — count of deals by status ───────────────────────
SELECT
  status                                      AS Deal_Status,
  COUNT(*)                                    AS Total_Deals
FROM deals
GROUP BY status;

-- ─── 6. Summary — which farmer has posted how many deals ──────────
SELECT
  f.name                                      AS Farmer_Name,
  f.username                                  AS Username,
  COUNT(d.id)                                 AS Total_Deals_Posted,
  SUM(CASE WHEN d.status='active' THEN 1 ELSE 0 END)  AS Active,
  SUM(CASE WHEN d.status='sold'   THEN 1 ELSE 0 END)  AS Sold,
  SUM(CASE WHEN d.status='closed' THEN 1 ELSE 0 END)  AS Closed
FROM farmers f
LEFT JOIN deals d ON f.id = d.farmer_id
GROUP BY f.id, f.name, f.username
ORDER BY Total_Deals_Posted DESC;

-- ─── 7. Deals with most dealer interest ──────────────────────────
SELECT
  d.id                                        AS Deal_ID,
  f.name                                      AS Farmer_Name,
  d.crop_type                                 AS Crop,
  d.grade                                     AS Grade,
  CONCAT('Rs ', d.asking_price)               AS Asking_Price,
  d.city                                      AS City,
  d.state                                     AS State,
  d.status                                    AS Status,
  COUNT(di.id)                                AS Total_Interested_Dealers
FROM deals d
JOIN farmers f ON d.farmer_id = f.id
LEFT JOIN deal_interests di ON d.id = di.deal_id AND di.status = 'interested'
GROUP BY d.id, f.name, d.crop_type, d.grade, d.asking_price, d.city, d.state, d.status
ORDER BY Total_Interested_Dealers DESC, d.created_at DESC;