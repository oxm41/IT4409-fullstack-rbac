const express = require("express");
const Permission = require("../models/Permission");
const Role = require("../models/Role");
const User = require("../models/User");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort, escapeRegex, pageMeta, roleView } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

// Số người dùng (chưa bị xóa) đang mang role
const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

// Kiểm tra mảng mã quyền: đúng kiểu và tồn tại trong danh mục
async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string"))
    return { status: 400, code: "VALIDATION_ERROR", details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")] };
  const known = new Set((await Permission.find({ code: { $in: perms } })).map((p) => p.code));
  const unknown = perms.filter((p) => !known.has(p));
  if (unknown.length)
    return { status: 400, code: "PERMISSION_NOT_FOUND", details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)) };
  return null;
}

// TODO: Tự viết các endpoint theo đặc tả mục II.3.9–3.10:
// - GET /roles
// - POST /roles
// - GET /roles/:roleId
// - PATCH /roles/:roleId
// - DELETE /roles/:roleId
// - GET /roles/:roleId/permissions
// - PUT /roles/:roleId/permissions

// 2.8
// Middleware nạp vai trò theo roleId
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId)
    ? await Role.findById(roleId)
    : null;
  if (!role)
    return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

// 1. GET /roles
router.get("/", requirePermission("roles:read"), async (req, res) => {
  // 1. Kiểm tra phân trang và sắp xếp
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
  if (details.length)
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  // 2. Tìm trong tên và mã vai trò
  const filter = {};
  if (q.q)
  {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ name: re }, { code: re }];
  }

  // 3. Lấy danh sách và đếm người dùng của từng vai trò
  const [roles, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const counts = await Promise.all(roles.map((r) => countUsers(r._id)));

  res.json({
    data: roles.map((r, i) => roleView(r, counts[i])),
    meta: pageMeta(page, limit, totalItems),
  });
});

// 2. POST /roles
router.post("/", requirePermission("roles:create"), async (req, res) => {
  // 1. Allow-list
  const body = req.body || {};
  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);
  if (details.length)
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  // 2. Kiểm tra danh sách quyền
  const permissions = body.permissions === undefined ? [] : body.permissions;
  const error = await checkPermissionList(permissions);
  if (error)
    return fail(res, error.status, error.code, "Danh sách quyền không hợp lệ.", error.details);

  // 3. Chống leo thang
  const missing = missingPermissions(permissions, req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể cấp quyền: ${missing.join(", ")}.`);

  // 4. Kiểm tra trùng mã vai trò
  if (body.code && await Role.exists({ code: String(body.code).trim() }))
    return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");

  // 5. Tạo vai trò tùy chỉnh
  const role = await Role.create({
    code: body.code,
    name: body.name,
    description: body.description,
    isSystem: false,
    permissions: [...new Set(permissions)],
  });
  res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

// 3. GET /roles/:roleId
router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

// 4. PATCH /roles/:roleId
router.patch("/:roleId", requirePermission("roles:update"), loadRole, async (req, res) => {
  // 1. Chỉ nhận tên và mô tả
  const body = req.body || {};
  const details = notAllowedFields(body, ["name", "description"]);
  if (details.length)
    return fail(res, 400, "FIELD_NOT_ALLOWED", "Có trường không được phép.", details);

  // 2. Chỉ cập nhật trường có trong body
  for (const k of ["name", "description"])
    if (k in body)
      req.role[k] = body[k];
  await req.role.save();

  res.json(roleView(req.role, await countUsers(req.role._id)));
});

// 5. DELETE /roles/:roleId
router.delete("/:roleId", requirePermission("roles:delete"), loadRole, async (req, res) => {
  // 1. Chặn xóa vai trò hệ thống
  if (req.role.isSystem)
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");

  // 2. Chặn xóa vai trò đang được gán
  if (await countUsers(req.role._id) > 0)
    return fail(res, 409, "ROLE_IN_USE", "Vai trò đang được gán cho người dùng.");

  // 3. Xóa vai trò
  await req.role.deleteOne();
  return res.status(204).end();
});

// 6. GET /roles/:roleId/permissions
router.get("/:roleId/permissions", requirePermission("roles:read"), loadRole, async (req, res) => {
  const data = await Permission.find({ code: { $in: req.role.permissions } })
    .select("code resource action description -_id")
    .sort({ resource: 1, code: 1 });

  res.json({ data, meta: { totalItems: data.length } });
});

// 7. PUT /roles/:roleId/permissions
router.put("/:roleId/permissions", requirePermission("roles:update"), loadRole, async (req, res) => {
  // 1. Allow-list và kiểm tra danh sách quyền
  const body = req.body || {};
  const details = notAllowedFields(body, ["permissions"]);
  if (details.length)
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const error = await checkPermissionList(body.permissions);
  if (error)
    return fail(res, error.status, error.code, "Danh sách quyền không hợp lệ.", error.details);

  // 2. Chặn thay đổi bộ quyền của vai trò hệ thống
  if (req.role.isSystem)
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể đổi quyền của vai trò hệ thống.");

  // 3. Chống leo thang trên cả quyền thêm và quyền gỡ
  const permissions = [...new Set(body.permissions)];
  const changed = [
    ...permissions.filter((p) => !req.role.permissions.includes(p)),
    ...req.role.permissions.filter((p) => !permissions.includes(p)),
  ];
  const missing = missingPermissions(changed, req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể thay đổi quyền: ${missing.join(", ")}.`);

  // 4. Lưu bộ quyền mới
  req.role.permissions = permissions;
  await req.role.save();

  res.json(roleView(req.role, await countUsers(req.role._id)));
});

module.exports = router;
