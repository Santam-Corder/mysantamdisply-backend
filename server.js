const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const crypto = require('crypto');
const Database = require('better-sqlite3');

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const SQLITE_FILE = path.join(DATA_DIR, 'dashboard.db');
const LEGACY_JSON_FILE = path.join(DATA_DIR, 'db.json');

const DEFAULT_ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const DEFAULT_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function nowIso() {
  return new Date().toISOString();
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(password, salt, 120000, 64, 'sha512').toString('hex');
  return { salt, hash };
}

function verifyPassword(password, salt, expectedHash) {
  const computedHash = hashPassword(password, salt).hash;
  const a = Buffer.from(computedHash, 'hex');
  const b = Buffer.from(expectedHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function validateProjectPayload(input, db) {
  const title = String(input.title || '').trim();
  const status = String(input.status || '').trim();
  const deadline = String(input.deadline || '').trim();
  const deadlineTime = String(input.deadlineTime || '23:59').trim() || '23:59';
  const leadId = Number(input.leadId);
  const progress = Number(input.progress);
  const team = Array.isArray(input.team) ? input.team.map(Number).filter(Number.isFinite) : [];

  const validStatuses = new Set(['active', 'completed', 'declined']);
  if (!title) throw new Error('title is required');
  if (!validStatuses.has(status)) throw new Error('status must be active, completed, or declined');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(deadline)) throw new Error('deadline must be YYYY-MM-DD');
  if (!/^\d{2}:\d{2}$/.test(deadlineTime)) throw new Error('deadlineTime must be HH:MM');
  if (!Number.isFinite(leadId)) throw new Error('leadId must be a number');
  if (!Number.isFinite(progress) || progress < 0 || progress > 100) throw new Error('progress must be 0-100');

  const lead = db.prepare('SELECT id, name FROM team_members WHERE id = ?').get(leadId);

  return {
    title,
    status,
    deadline,
    deadlineTime,
    leadId,
    lead: lead ? lead.name : String(input.lead || 'Unknown'),
    progress,
    team
  };
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';

    req.on('data', (chunk) => {
      body += chunk.toString();
      if (body.length > 1_000_000) {
        reject(new Error('Request body too large'));
      }
    });

    req.on('end', () => {
      if (!body) {
        resolve({});
        return;
      }

      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });

    req.on('error', reject);
  });
}

function json(res, statusCode, payload) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(payload));
}

function sendFile(res, filePath) {
  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentTypeMap = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon'
  };

  const contentType = contentTypeMap[ext] || 'application/octet-stream';
  res.writeHead(200, { 'Content-Type': contentType });
  fs.createReadStream(filePath).pipe(res);
}

function setupDatabase() {
  ensureDataDir();
  const db = new Database(SQLITE_FILE);
  db.pragma('journal_mode = WAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS team_members (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      position TEXT,
      department TEXT,
      avatar TEXT
    );

    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      status TEXT NOT NULL,
      deadline TEXT NOT NULL,
      deadline_time TEXT,
      lead_id INTEGER,
      lead TEXT,
      progress INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY(lead_id) REFERENCES team_members(id)
    );

    CREATE TABLE IF NOT EXISTS project_team (
      project_id INTEGER NOT NULL,
      member_id INTEGER NOT NULL,
      PRIMARY KEY(project_id, member_id),
      FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
      FOREIGN KEY(member_id) REFERENCES team_members(id)
    );

    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
    CREATE INDEX IF NOT EXISTS idx_project_team_project_id ON project_team(project_id);
  `);

  const userCount = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
  if (userCount === 0) {
    const { salt, hash } = hashPassword(DEFAULT_ADMIN_PASSWORD);
    db.prepare(
      'INSERT INTO users (username, password_salt, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(DEFAULT_ADMIN_USERNAME, salt, hash, 'admin', nowIso());

    console.log(`Created default admin user: ${DEFAULT_ADMIN_USERNAME}`);
  }

  const memberCount = db.prepare('SELECT COUNT(*) AS c FROM team_members').get().c;
  if (memberCount === 0 && fs.existsSync(LEGACY_JSON_FILE)) {
    const raw = fs.readFileSync(LEGACY_JSON_FILE, 'utf8');
    const parsed = JSON.parse(raw);

    const teamMembers = Array.isArray(parsed.teamMembers) ? parsed.teamMembers : [];
    const projects = Array.isArray(parsed.projects) ? parsed.projects : [];

    const insertMember = db.prepare(
      'INSERT INTO team_members (id, name, position, department, avatar) VALUES (?, ?, ?, ?, ?)'
    );

    const insertProject = db.prepare(
      'INSERT INTO projects (id, title, status, deadline, deadline_time, lead_id, lead, progress) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    );

    const insertProjectTeam = db.prepare(
      'INSERT OR IGNORE INTO project_team (project_id, member_id) VALUES (?, ?)'
    );

    const seedTransaction = db.transaction(() => {
      teamMembers.forEach((member) => {
        insertMember.run(
          Number(member.id),
          String(member.name || ''),
          String(member.position || ''),
          String(member.department || ''),
          String(member.avatar || '')
        );
      });

      projects.forEach((project) => {
        insertProject.run(
          Number(project.id),
          String(project.title || ''),
          String(project.status || 'active'),
          String(project.deadline || ''),
          String(project.deadlineTime || '23:59'),
          Number(project.leadId) || null,
          String(project.lead || ''),
          Number(project.progress) || 0
        );

        const team = Array.isArray(project.team) ? project.team : [];
        team.forEach((memberId) => {
          if (Number.isFinite(Number(memberId))) {
            insertProjectTeam.run(Number(project.id), Number(memberId));
          }
        });
      });
    });

    seedTransaction();
    console.log('Seeded SQLite database from data/db.json');
  }

  return db;
}

function getDashboardData(db) {
  const teamMembers = db.prepare('SELECT id, name, position, department, avatar FROM team_members ORDER BY name').all();
  const projects = db
    .prepare(
      'SELECT id, title, status, deadline, deadline_time AS deadlineTime, lead_id AS leadId, lead, progress FROM projects ORDER BY id'
    )
    .all();

  const projectTeamRows = db.prepare('SELECT project_id AS projectId, member_id AS memberId FROM project_team').all();
  const teamByProjectId = new Map();
  projectTeamRows.forEach((row) => {
    if (!teamByProjectId.has(row.projectId)) {
      teamByProjectId.set(row.projectId, []);
    }
    teamByProjectId.get(row.projectId).push(row.memberId);
  });

  const projectsWithTeam = projects.map((project) => ({
    ...project,
    deadlineTime: project.deadlineTime || '23:59',
    team: teamByProjectId.get(project.id) || []
  }));

  return { teamMembers, projects: projectsWithTeam };
}

function getAuthUser(req, db) {
  const authHeader = req.headers.authorization || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;

  const token = match[1];
  const session = db
    .prepare(
      `SELECT s.token, s.user_id AS userId, s.expires_at AS expiresAt, u.username, u.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ?`
    )
    .get(token);

  if (!session) return null;
  if (new Date(session.expiresAt).getTime() <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }

  return {
    token,
    id: session.userId,
    username: session.username,
    role: session.role
  };
}

const db = setupDatabase();

const server = http.createServer(async (req, res) => {
  try {
    const requestUrl = new URL(req.url, `http://${req.headers.host}`);
    const pathname = requestUrl.pathname;

    if (req.method === 'GET' && pathname === '/api/health') {
      json(res, 200, { ok: true });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/login') {
      const body = await parseBody(req);
      const username = String(body.username || '').trim();
      const password = String(body.password || '');

      if (!username || !password) {
        json(res, 400, { error: 'username and password are required' });
        return;
      }

      const user = db
        .prepare('SELECT id, username, password_salt AS passwordSalt, password_hash AS passwordHash, role FROM users WHERE username = ?')
        .get(username);

      if (!user || !verifyPassword(password, user.passwordSalt, user.passwordHash)) {
        json(res, 401, { error: 'Invalid credentials' });
        return;
      }

      const token = crypto.randomBytes(32).toString('hex');
      const createdAt = nowIso();
      const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();

      db.prepare('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').run(
        token,
        user.id,
        createdAt,
        expiresAt
      );

      json(res, 200, {
        token,
        expiresAt,
        user: {
          id: user.id,
          username: user.username,
          role: user.role
        }
      });
      return;
    }

    if (pathname.startsWith('/api/')) {
      const authUser = getAuthUser(req, db);

      if (!authUser && pathname !== '/api/login' && pathname !== '/api/health') {
        json(res, 401, { error: 'Unauthorized' });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/logout') {
        db.prepare('DELETE FROM sessions WHERE token = ?').run(authUser.token);
        json(res, 200, { ok: true });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/me') {
        json(res, 200, {
          user: {
            id: authUser.id,
            username: authUser.username,
            role: authUser.role
          }
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/dashboard') {
        json(res, 200, getDashboardData(db));
        return;
      }

      if (req.method === 'GET' && pathname === '/api/team-members') {
        json(res, 200, getDashboardData(db).teamMembers);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/projects') {
        json(res, 200, getDashboardData(db).projects);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/projects') {
        const payload = await parseBody(req);
        const project = validateProjectPayload(payload, db);

        const insertProject = db.prepare(
          'INSERT INTO projects (title, status, deadline, deadline_time, lead_id, lead, progress) VALUES (?, ?, ?, ?, ?, ?, ?)'
        );

        const insertTeam = db.prepare('INSERT OR IGNORE INTO project_team (project_id, member_id) VALUES (?, ?)');

        const transaction = db.transaction(() => {
          const result = insertProject.run(
            project.title,
            project.status,
            project.deadline,
            project.deadlineTime,
            project.leadId,
            project.lead,
            project.progress
          );

          project.team.forEach((memberId) => insertTeam.run(result.lastInsertRowid, memberId));
          return Number(result.lastInsertRowid);
        });

        const createdId = transaction();
        const created = getDashboardData(db).projects.find((item) => item.id === createdId);
        json(res, 201, created);
        return;
      }

      const projectMatch = pathname.match(/^\/api\/projects\/(\d+)$/);
      if (projectMatch) {
        const projectId = Number(projectMatch[1]);

        const existing = db.prepare('SELECT id FROM projects WHERE id = ?').get(projectId);
        if (!existing) {
          json(res, 404, { error: 'Project not found' });
          return;
        }

        if (req.method === 'PUT') {
          const payload = await parseBody(req);
          const project = validateProjectPayload(payload, db);

          const updateProject = db.prepare(
            `UPDATE projects
             SET title = ?, status = ?, deadline = ?, deadline_time = ?, lead_id = ?, lead = ?, progress = ?
             WHERE id = ?`
          );

          const clearTeam = db.prepare('DELETE FROM project_team WHERE project_id = ?');
          const insertTeam = db.prepare('INSERT OR IGNORE INTO project_team (project_id, member_id) VALUES (?, ?)');

          const transaction = db.transaction(() => {
            updateProject.run(
              project.title,
              project.status,
              project.deadline,
              project.deadlineTime,
              project.leadId,
              project.lead,
              project.progress,
              projectId
            );

            clearTeam.run(projectId);
            project.team.forEach((memberId) => insertTeam.run(projectId, memberId));
          });

          transaction();

          const updated = getDashboardData(db).projects.find((item) => item.id === projectId);
          json(res, 200, updated);
          return;
        }

        if (req.method === 'DELETE') {
          const transaction = db.transaction(() => {
            db.prepare('DELETE FROM project_team WHERE project_id = ?').run(projectId);
            db.prepare('DELETE FROM projects WHERE id = ?').run(projectId);
          });

          transaction();
          json(res, 200, { id: projectId });
          return;
        }
      }

      json(res, 404, { error: 'Not found' });
      return;
    }

    if (req.method !== 'GET') {
      res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Method not allowed' }));
      return;
    }

    const safePath = path.normalize(pathname).replace(/^\.\.(\/|\\|$)/, '');
    let filePath = path.join(PUBLIC_DIR, safePath === '/' ? 'index.html' : safePath);

    if (!filePath.startsWith(PUBLIC_DIR)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
      filePath = path.join(filePath, 'index.html');
    }

    sendFile(res, filePath);
  } catch (error) {
    json(res, 400, { error: error.message || 'Bad request' });
  }
});

server.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
  console.log(`SQLite DB: ${SQLITE_FILE}`);
});
