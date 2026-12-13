const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");

const router = express.Router();
router.use(authenticate);

// TODO: GET /permissions — lọc resource (nếu có), sắp xếp theo resource, code (mục II.3.11)
// 2.8
router.get("/", requirePermission("permissions:read"), async (req, res) => {
  // 1. Lọc theo resource
  const filter = req.query.resource
    ? { resource: String(req.query.resource) }
    : {};

  // 2. Lấy danh mục và sắp xếp
  const data = await Permission.find(filter)
    .select("code resource action description -_id")
    .sort({ resource: 1, code: 1 });

  res.json({ data, meta: { totalItems: data.length } });
});

module.exports = router;
