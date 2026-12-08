const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");

const router = express.Router();
router.use(authenticate);

// TODO: GET /permissions — lọc resource (nếu có), sắp xếp theo resource, code (mục II.3.11)
router.get("/", requirePermission("permissions:read"), async (req, res) => {
  res.status(501).json({ error: { code: "NOT_IMPLEMENTED", message: "TODO: GET /permissions chưa được cài đặt." } });
});

module.exports = router;
