const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort, escapeRegex, pageMeta, userView, roleSummary } = require("../utils/http");

const router = express.Router();
router.use(authenticate); // mọi endpoint dưới đây đều cần đăng nhập

// Middleware nạp user theo :userId (bỏ qua user đã xóa mềm)
async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  next();
}

// TODO: loadRole tương tự loadUser, trả 404 ROLE_NOT_FOUND
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId)
    ? await Role.findById(roleId)
    : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

// 2.3. GET /users
router.get("/", requirePermission("users:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);
  if (q.status && !["active", "locked"].includes(q.status)) details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  // TODO: kiểm tra roleId (ObjectId hợp lệ) và q (tối thiểu 2 ký tự)
  if (q.roleId !== undefined && (typeof q.roleId !== "string" || !isObjectId(q.roleId))) 
    details.push(detail("roleId", "INVALID_VALUE", "roleId phải là ObjectId hợp lệ."));

  if (q.q !== undefined && (typeof q.q !== "string" || q.q.trim().length < 2))
    details.push(detail("q", "INVALID_VALUE", "Từ khóa phải có ít nhất 2 ký tự."));

  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId; // mảng chứa phần tử roleId
  if (q.q) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit).populate("roles"),
    User.countDocuments(filter),
  ]);
  res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
});

// 2.4. POST /users
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

router.post("/", requirePermission("users:create"), async (req, res) => {
  const body = req.body || {};
  // 1. Allow-list: chỉ nhận các trường này
  const details = notAllowedFields(body, ["email", "fullName", "phone", "password", "roleIds"]);
  if (!body.password) details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
  else if (!PASSWORD_RE.test(body.password)) details.push(detail("password", "WEAK_PASSWORD", "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."));
  // TODO: roleIds (nếu có) phải là mảng ObjectId hợp lệ
  if (body.roleIds !== undefined && (!Array.isArray(body.roleIds) || !body.roleIds.every((id) => typeof id === "string" && isObjectId(id))))
    details.push(detail("roleIds", "INVALID_VALUE", "roleIds phải là mảng ObjectId hợp lệ."));

  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  // 2. Vai trò: có roleIds -> cần roles:assign, mọi role phải tồn tại, không vượt quyền người gọi
  let roles = [];
  const roleIds = [...new Set(body.roleIds || [])];
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign")) return fail(res, 403, "FORBIDDEN", "Gán role khi tạo người dùng cần quyền roles:assign.");
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");
    // TODO: dùng missingPermissions(...) -> 403 PRIVILEGE_ESCALATION
    const missing = missingPermissions(roles.flatMap((r) => r.permissions), req.permissions);
    if (missing.length)
      return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể gán vai trò vì bạn không có quyền: ${missing.join(", ")}.`);
  } else {
    roles = await Role.find({ code: "member" }); // mặc định
  }

  // 3. Email trùng -> 409 (kiểm tra trước để trả lỗi rõ ràng; unique index là lưới an toàn)
  if (body.email && (await User.exists({ email: String(body.email).trim().toLowerCase() })))
    return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");

  // 4. Tạo – lỗi validation của schema được error handler chuyển thành 400
  const user = await User.create({
    email: body.email,
    fullName: body.fullName,
    phone: body.phone ?? null,
    passwordHash: await bcrypt.hash(body.password, 10),
    roles: roles.map((r) => r._id),
  });
  await user.populate("roles");
  res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});

// GET /users/:userId
router.get("/:userId", requirePermission("users:read"), loadUser, (req, res) => res.json(userView(req.target)));

// 2.5. PATCH /users/:userId
router.patch("/:userId", requirePermission("users:update"), loadUser, async (req, res) => {
  // TODO: tự viết theo mục 2.5
  const body = req.body || {};
  const user = req.target;
  // 1. Allow-list fullName, phone, email, status
  const invalidFields = notAllowedFields(body, ["fullName", "phone", "email", "status"]);
  if (invalidFields.length)
    return fail(res, 400, "FIELD_NOT_ALLOWED", "Có trường không được phép", invalidFields)

  // 2. status chỉ nhận active | locked
  if ("status" in body && !["active", "locked"].includes(body.status))
    return fail(res, 400, "VALIDATION_ERROR", "Status không hợp lệ, chỉ nhận active hoặc locked.", [detail("status", "INVALID_VALUE", "Status chỉ nhận active hoặc locked.")]);

  // 3. Không tự khóa hoặc khóa super-admin cuối cùng
  if (body.status === "locked" && user.status !== "locked") 
  {
    if (String(user._id) === String(req.user._id))
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự khóa chính mình.");
    if (await isLastSuperAdmin(user))
      return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể khóa super-admin cuối cùng.");
  }

  // 4. Đổi email trùng
  if ("email" in body)
  {
    body.email = String(body.email).trim().toLowerCase();
    const duplicate = await User.exists({
      email: body.email,
      _id: { $ne: user._id },
    });
    if (duplicate)
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  }

  // Gợi ý bước 5 — không ghi null cho trường thiếu:
  for (const k of ["fullName", "phone", "email", "status"]) 
    if (k in body) 
      user[k] = body[k];
  await user.save(); // save() chạy lại validator của schema
  res.json(userView(user));
});

// 2.6. DELETE /users/:userId (xóa mềm)
router.delete("/:userId", requirePermission("users:delete"), loadUser, async (req, res) => {
  // TODO: chặn tự xóa (403), chặn xóa super-admin cuối cùng (409), đặt status = "deleted", save(), trả 204
  const user = req.target;
  // 1. Chặn tự xóa
  if (String(user._id) === String(req.user._id))
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự xóa chính mình.");

  // 2. Chặn xóa super-admin cuối cùng
  if (user.status === "active" && await isLastSuperAdmin(user))
    return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể xóa super-admin cuối cùng.");

  // 3. Đặt status = "deleted" và save()
  user.status = "deleted";
  await user.save();

  return res.status(204).end();
});

// GET /users/:userId/roles
router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => {
  // TODO: trả { data: req.target.roles.map(roleSummary), meta: { totalItems: ... } }
  const data = req.target.roles.map(roleSummary);
  res.json({ data, meta: { totalItems: data.length } });
});

// 2.7. PUT /users/:userId/roles/:roleId — idempotent
router.put("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => {
  // 1. Chống leo thang
  const missing = missingPermissions(req.role.permissions, req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`);
  // 2. Gán vai trò, không tạo bản trùng
  await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } }); // không tạo bản trùng
  res.status(204).end();
});

// DELETE /users/:userId/roles/:roleId
router.delete("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => {
  // TODO: chặn tự gỡ (403), chống leo thang (403), gỡ super-admin khỏi super-admin cuối cùng (409), dùng $pull, trả 204
  // 2.7
  // 1. Chặn tự gỡ
  if (String(req.target._id) === String(req.user._id))
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự gỡ vai trò của mình.");
  
  // 2. Chống leo thang
  const missing = missingPermissions(req.role.permissions, req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể gỡ role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`);

  // 3. Gỡ super-admin khỏi super-admin cuối cùng
  if (req.role.code === "super-admin" && req.target.status === "active" && await isLastSuperAdmin(req.target))
    return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể gỡ vai trò của super-admin cuối cùng.");

  // 4. Dùng $pull để gỡ role khỏi mảng roles
  await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });
  
  res.status(204).end();
});

module.exports = router;
