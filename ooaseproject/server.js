require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { Server } = require('socket.io');

const app = express();
const httpServer = http.createServer(app);
const io = new Server(httpServer, { maxHttpBufferSize: 2e6 });
const port = Number(process.env.PORT || 4173);
const host = process.env.HOST || (process.env.NODE_ENV === 'production' ? '0.0.0.0' : '127.0.0.1');
const mongoUri = process.env.MONGODB_URI;
const sessionSecret = process.env.SESSION_SECRET || '';
const sessionDuration = 8 * 60 * 60 * 1000;
const isDatabaseReady = () => mongoose.connection.readyState === 1;
const isBackendReady = () => isDatabaseReady() && sessionSecret.length >= 32;
const roles = ['Administrator', 'Receptionist', 'Lab staff', 'Doctor'];
const roleAccess = {
  Administrator: ['patients', 'doctors', 'tests', 'bookings', 'reports', 'settings'],
  Receptionist: ['patients', 'doctors', 'tests', 'bookings'],
  'Lab staff': ['patients', 'tests', 'bookings', 'reports'],
  Doctor: ['patients', 'doctors', 'tests', 'bookings', 'reports']
};
const roleWriteAccess = {
  Administrator: ['patients', 'doctors', 'tests', 'bookings', 'reports', 'settings'],
  Receptionist: ['patients', 'bookings'],
  'Lab staff': ['tests', 'bookings', 'reports'],
  Doctor: ['bookings', 'reports']
};
const idConfig = {
  patients: ['PT', 4], doctors: ['DR', 3], tests: ['LT', 3],
  bookings: ['BK', 4], reports: ['RP', 4]
};

app.disable('x-powered-by');
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'", 'ws:', 'wss:'],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: '2mb' }));
app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  const expected = `${req.protocol}://${req.get('host')}`;
  if (origin && origin !== expected) return res.status(403).json({ error: 'Cross-origin requests are not allowed.' });
  next();
});

const store = mongoUri ? MongoStore.create({
  mongoUrl: mongoUri,
  collectionName: 'sessions',
  ttl: sessionDuration / 1000,
  autoRemove: 'native'
}) : undefined;
const sessionMiddleware = session({
  name: 'clarity.sid',
  secret: sessionSecret || crypto.randomBytes(48).toString('hex'),
  store,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: sessionDuration
  }
});
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);
io.use((socket, next) => {
  if (!isBackendReady() || !socket.request.session?.userId) return next(new Error('Authentication required'));
  next();
});
io.on('connection', socket => socket.join('lab-workspace'));

const recordSchema = new mongoose.Schema({
  recordId: { type: String, required: true, unique: true, index: true },
  payload: { type: mongoose.Schema.Types.Mixed, required: true },
  isDeleted: { type: Boolean, default: false }
}, { timestamps: true, versionKey: false });
const makeModel = (name, collection) => mongoose.models[name] || mongoose.model(name, recordSchema, collection);
const collections = {
  patients: makeModel('Patient', 'patients'),
  doctors: makeModel('Doctor', 'doctors'),
  tests: makeModel('LaboratoryTest', 'tests'),
  bookings: makeModel('Booking', 'bookings'),
  reports: makeModel('Report', 'reports'),
  settings: makeModel('WorkspaceSettings', 'settings')
};
const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 120 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true, maxlength: 254 },
  role: { type: String, required: true, enum: roles },
  passwordHash: { type: String, required: true, select: false },
  active: { type: Boolean, default: true }
}, { timestamps: true });
const User = mongoose.models.User || mongoose.model('User', userSchema);

function modelFor(resource) {
  return collections[resource] && resource !== 'settings' ? collections[resource] : null;
}
function canAccess(user, resource) { return (roleAccess[user.role] || []).includes(resource); }
function canWrite(user, resource) { return (roleWriteAccess[user.role] || []).includes(resource); }
function requireBackend(req, res, next) {
  if (!isBackendReady()) return res.status(503).json({ error: 'Backend is not ready. Configure MongoDB and a 32-character SESSION_SECRET.' });
  next();
}
async function requireAuth(req, res, next) {
  if (!isBackendReady()) return res.status(503).json({ error: 'Backend is not ready.' });
  if (!req.session?.userId) return res.status(401).json({ error: 'Sign in required.' });
  const user = await User.findOne({ _id: req.session.userId, active: true }).select('name email role').lean();
  if (!user) {
    req.session.destroy(() => {});
    return res.status(401).json({ error: 'Sign in required.' });
  }
  req.user = { id: String(user._id), name: user.name, email: user.email, role: user.role };
  next();
}
function requireRole(...allowed) {
  return (req, res, next) => allowed.includes(req.user.role)
    ? next()
    : res.status(403).json({ error: 'Your account does not have access to this action.' });
}
function requireResource(resource) {
  return (req, res, next) => canAccess(req.user, resource)
    ? next()
    : res.status(403).json({ error: 'Your account does not have access to this information.' });
}
function safeUser(user) { return { id: String(user._id), name: user.name, email: user.email, role: user.role }; }

async function readWorkspace(user) {
  const entries = await Promise.all(Object.entries(collections).map(async ([key, Model]) => {
    if (key !== 'settings' && !canAccess(user, key)) return [key, []];
    if (key === 'settings' && !canAccess(user, key)) return [key, {}];
    const records = await Model.find({ isDeleted: { $ne: true } }, { _id: 0, recordId: 1, payload: 1 }).lean();
    return [key, key === 'settings' ? (records[0]?.payload || {}) : records.map(record => record.payload)];
  }));
  return Object.fromEntries(entries);
}
async function writeCollection(Model, records) {
  const safeRecords = records.filter(record => record && typeof record.id === 'string' && record.id.length <= 80);
  if (!safeRecords.length) return;
  const existing = await Model.find({ recordId: { $in: safeRecords.map(record => record.id) } }, { _id: 0, recordId: 1, payload: 1, isDeleted: 1 }).lean();
  const current = new Map(existing.map(record => [record.recordId, record]));
  const changed = safeRecords.filter(record => !current.get(record.id)?.isDeleted && JSON.stringify(current.get(record.id)?.payload) !== JSON.stringify(record));
  if (changed.length) {
    await Model.bulkWrite(changed.map(record => ({
      updateOne: { filter: { recordId: record.id, isDeleted: { $ne: true } }, update: { $set: { payload: record, isDeleted: false } }, upsert: true }
    })), { ordered: true });
  }
}
async function nextRecordId(resource) {
  const [prefix] = idConfig[resource];
  return `${prefix}-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}
function emitWorkspaceUpdate() { io.to('lab-workspace').emit('workspace:updated', { at: Date.now() }); }

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-8', legacyHeaders: false });
const publicBookingLimiter = rateLimit({ windowMs: 60 * 1000, limit: 6, standardHeaders: 'draft-8', legacyHeaders: false });

app.get('/api/health', (_req, res) => res.json({
  api: 'Clarity Diagnostics DLMS',
  database: isDatabaseReady() ? 'connected' : 'not-configured',
  ready: isBackendReady(),
  secureSessionConfigured: sessionSecret.length >= 32
}));

app.post('/api/auth/login', requireBackend, loginLimiter, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const user = await User.findOne({ email, active: true }).select('+passwordHash');
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Email or password is incorrect.' });
  }
  await new Promise((resolve, reject) => req.session.regenerate(error => error ? reject(error) : resolve()));
  req.session.userId = String(user._id);
  await new Promise((resolve, reject) => req.session.save(error => error ? reject(error) : resolve()));
  res.json({ user: safeUser(user) });
});

app.get('/api/auth/session', requireAuth, (req, res) => res.json({ user: req.user }));
app.post('/api/auth/logout', (req, res) => {
  if (!req.session) return res.status(204).end();
  req.session.destroy(error => {
    if (error) return res.status(500).json({ error: 'Sign out failed.' });
    res.clearCookie('clarity.sid', { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' });
    res.status(204).end();
  });
});

app.get('/api/auth/users', requireAuth, requireRole('Administrator'), async (_req, res) => {
  const users = await User.find({}, 'name email role active createdAt').sort({ name: 1 }).lean();
  res.json(users.map(user => ({ ...safeUser(user), active: user.active, createdAt: user.createdAt })));
});
app.post('/api/auth/users', requireAuth, requireRole('Administrator'), async (req, res) => {
  const { name, email, password, role } = req.body || {};
  if (!name || !email || !password || !roles.includes(role)) return res.status(400).json({ error: 'Name, email, password, and a valid role are required.' });
  if (String(password).length < 12) return res.status(400).json({ error: 'Choose a password with at least 12 characters.' });
  const normalizedEmail = String(email).trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) return res.status(400).json({ error: 'Enter a valid email address.' });
  try {
    const user = await User.create({ name, email: normalizedEmail, role, passwordHash: await bcrypt.hash(password, 12) });
    res.status(201).json({ user: safeUser(user) });
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: 'An account already uses that email.' });
    throw error;
  }
});

app.post('/api/public/bookings', publicBookingLimiter, requireBackend, async (req, res) => {
  const name = String(req.body?.name || '').trim().slice(0, 120);
  const phone = String(req.body?.phone || '').trim().slice(0, 40);
  const email = String(req.body?.email || '').trim().slice(0, 254);
  const testId = String(req.body?.testId || '').trim();
  const date = String(req.body?.date || '').trim();
  const time = String(req.body?.time || '').trim().slice(0, 40);
  if (!name || !phone || !testId || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !time) {
    return res.status(400).json({ error: 'Name, phone, test, date, and time are required.' });
  }
  const testRecord = await collections.tests.findOne({ recordId: testId });
  if (!testRecord) return res.status(400).json({ error: 'That laboratory test is not available.' });
  let patientRecord = await collections.patients.findOne({ 'payload.phone': phone });
  if (!patientRecord) {
    const patient = { id: await nextRecordId('patients'), name, age: 0, gender: 'Prefer not to say', phone, email, address: '', created: date };
    patientRecord = await collections.patients.create({ recordId: patient.id, payload: patient });
  }
  const booking = { id: await nextRecordId('bookings'), patientId: patientRecord.recordId, testId, date, time, status: 'Pending', doctorId: '' };
  await collections.bookings.create({ recordId: booking.id, payload: booking });
  emitWorkspaceUpdate();
  res.status(201).json({ bookingId: booking.id, message: 'Appointment request received.' });
});

app.get('/api/public/tests', requireBackend, async (_req, res) => {
  const records = await collections.tests.find({ isDeleted: { $ne: true } }, { _id: 0, payload: 1 }).lean();
  res.json(records.map(record => record.payload));
});

app.get('/api/data', requireAuth, async (req, res) => {
  res.json({ connected: true, data: await readWorkspace(req.user) });
});

app.put('/api/data', requireAuth, async (req, res) => {
  const body = req.body || {};
  for (const resource of Object.keys(idConfig)) {
    if (canWrite(req.user, resource) && body[resource] !== undefined && !Array.isArray(body[resource])) {
      return res.status(400).json({ error: `${resource} must be an array.` });
    }
  }
  const writes = Object.keys(idConfig).filter(resource => canWrite(req.user, resource) && Array.isArray(body[resource]))
    .map(resource => writeCollection(collections[resource], body[resource]));
  if (canWrite(req.user, 'settings') && body.settings && typeof body.settings === 'object') {
    writes.push(collections.settings.updateOne({ recordId: 'workspace' }, { $set: { payload: body.settings } }, { upsert: true }));
  }
  await Promise.all(writes);
  emitWorkspaceUpdate();
  res.json({ connected: true, saved: true });
});

app.get('/api/:resource', requireAuth, async (req, res) => {
  const Model = modelFor(req.params.resource);
  if (!Model) return res.status(404).json({ error: 'Unknown resource.' });
  if (!canAccess(req.user, req.params.resource)) return res.status(403).json({ error: 'Your account cannot access this information.' });
  const records = await Model.find({ isDeleted: { $ne: true } }, { _id: 0, payload: 1 }).lean();
  res.json(records.map(record => record.payload));
});

app.post('/api/:resource', requireAuth, async (req, res) => {
  const resource = req.params.resource;
  const Model = modelFor(resource);
  if (!Model) return res.status(404).json({ error: 'Unknown resource.' });
  if (!canWrite(req.user, resource)) return res.status(403).json({ error: 'Your account cannot create this information.' });
  const record = { ...req.body };
  if (!record.id) record.id = await nextRecordId(resource);
  const created = await Model.create({ recordId: record.id, payload: record });
  emitWorkspaceUpdate();
  res.status(201).json(created.payload);
});

app.put('/api/:resource/:id', requireAuth, async (req, res) => {
  const resource = req.params.resource;
  const Model = modelFor(resource);
  if (!Model) return res.status(404).json({ error: 'Unknown resource.' });
  if (!canWrite(req.user, resource)) return res.status(403).json({ error: 'Your account cannot update this information.' });
  const record = { ...req.body, id: req.params.id };
  const result = await Model.findOneAndUpdate({ recordId: req.params.id, isDeleted: { $ne: true } }, { $set: { payload: record } }, { new: true }).lean();
  if (!result) return res.status(404).json({ error: 'Record not found.' });
  emitWorkspaceUpdate();
  res.json(result.payload);
});

app.delete('/api/:resource/:id', requireAuth, async (req, res) => {
  const resource = req.params.resource;
  const Model = modelFor(resource);
  if (!Model) return res.status(404).json({ error: 'Unknown resource.' });
  if (!canWrite(req.user, resource)) return res.status(403).json({ error: 'Your account cannot delete this information.' });
  const record = await Model.findOne({ recordId: req.params.id, isDeleted: { $ne: true } }, { _id: 0, payload: 1 }).lean();
  if (!record) return res.status(404).json({ error: 'Record not found.' });
  if (resource === 'patients' || resource === 'tests') {
    const relation = resource === 'patients' ? 'payload.patientId' : 'payload.testId';
    const bookings = await collections.bookings.find({ isDeleted: { $ne: true }, [relation]: req.params.id }, { _id: 0, recordId: 1 }).lean();
    const bookingIds = bookings.map(booking => booking.recordId);
    if (bookingIds.length) {
      await collections.bookings.updateMany({ recordId: { $in: bookingIds } }, { $set: { isDeleted: true } });
      await collections.reports.updateMany({ 'payload.bookingId': { $in: bookingIds } }, { $set: { isDeleted: true } });
    }
  }
  if (resource === 'doctors') {
    await collections.bookings.updateMany({ 'payload.doctorId': req.params.id, isDeleted: { $ne: true } }, { $set: { 'payload.doctorId': '' } });
  }
  const result = await Model.updateOne({ recordId: req.params.id, isDeleted: { $ne: true } }, { $set: { isDeleted: true } });
  if (!result.modifiedCount) return res.status(404).json({ error: 'Record not found.' });
  emitWorkspaceUpdate();
  res.status(204).end();
});

app.use(express.static(path.join(__dirname)));
app.get('/{*splat}', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(500).json({ error: 'The request could not be completed.' });
});

async function bootstrapAdmin() {
  const email = String(process.env.BOOTSTRAP_ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD || '';
  if (!email || !password) {
    console.warn('No bootstrap admin configured. Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD in .env.');
    return;
  }
  if (password.length < 12) {
    console.error('Bootstrap admin password must be at least 12 characters.');
    return;
  }
  if (await User.exists({ email })) return;
  await User.create({ name: 'Lab Administrator', email, role: 'Administrator', passwordHash: await bcrypt.hash(password, 12) });
  console.log(`Initial administrator created: ${email}`);
}

if (process.env.NODE_ENV === 'production' && (!mongoUri || sessionSecret.length < 32 || !process.env.BOOTSTRAP_ADMIN_EMAIL || (process.env.BOOTSTRAP_ADMIN_PASSWORD || '').length < 12)) {
  console.error('Production startup requires MONGODB_URI, SESSION_SECRET (32+ chars), BOOTSTRAP_ADMIN_EMAIL, and BOOTSTRAP_ADMIN_PASSWORD (12+ chars).');
  process.exit(1);
}

httpServer.listen(port, host, () => {
  console.log(`Clarity Diagnostics listening on ${host}:${port}`);
  if (!mongoUri) {
    console.log('MONGODB_URI is not set; the frontend will use browser demo storage.');
    return;
  }
  if (sessionSecret.length < 32) console.error('Set a random SESSION_SECRET with at least 32 characters before using the API.');
  mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 5000 })
    .then(bootstrapAdmin)
    .then(() => console.log(`MongoDB connected to database: ${mongoose.connection.name}`))
    .catch(error => console.error(`MongoDB initialization failed: ${error.message}`));
});
