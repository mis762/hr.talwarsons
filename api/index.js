const { neon } = require('@neondatabase/serverless');
const crypto = require('crypto');
const STAGES = ['Applied','Interview','Selected','On Hold','Rejected','Offer Issued','Offer Accepted','Joined'];
const FIELDS = ['name','mobile','email','post','department','address','qualification','experience','current_salary','expected_salary','notice','reference'];
let ready;
const sign = v => crypto.createHmac('sha256', process.env.HR_PASSWORD).update(v).digest('hex');
const same = (a, b) => crypto.timingSafeEqual(crypto.createHash('sha256').update(String(a)).digest(), crypto.createHash('sha256').update(String(b)).digest());
const isHR = req => {
  const [exp, sig] = ((req.headers.cookie || '').match(/(?:^|; )hr=([^;]+)/)?.[1] || '').split('.');
  return !!sig && +exp > Date.now() && same(sig, sign(exp));
};
module.exports = async (req, res) => {
  const out = (code, body) => res.status(code).json(body);
  try {
    if (!process.env.HR_PASSWORD || !process.env.DATABASE_URL) return out(500, { error: 'Setup incomplete' });
    const sql = neon(process.env.DATABASE_URL);
    ready = ready || (await sql('create table if not exists candidates(id serial primary key, created timestamptz default now(), mobile text unique, stage text default \'Applied\', data jsonb, resume text)'),
      await sql('create table if not exists settings(k text primary key, v text)'), true);
    const a = req.query.a, b = req.body || {};
    if (req.method === 'POST' && req.headers['content-type']?.indexOf('application/json') !== 0) return out(415, { error: 'Bad request' });
    if (a === 'apply' && req.method === 'POST') {
      if (b.website) return out(200, { ok: true });
      const d = {};
      FIELDS.forEach(f => d[f] = String(b[f] || '').trim().slice(0, 300));
      d.mobile = d.mobile.replace(/\D/g, '').slice(-10);
      if (!d.name || !d.post || d.mobile.length !== 10) return out(400, { error: 'Name, post and a 10-digit mobile number are required.' });
      const r = String(b.resume || '');
      if (r && (r.length > 4200000 || !/^data:(application\/pdf|image\/jpeg|image\/png);base64,[A-Za-z0-9+/=]+$/.test(r))) return out(400, { error: 'Resume must be a PDF, JPG or PNG under 3 MB.' });
      const x = await sql('insert into candidates(mobile,data,resume) values($1,$2,$3) on conflict(mobile) do nothing returning id', [d.mobile, JSON.stringify(d), r || null]);
      return x.length ? out(200, { ok: true }) : out(409, { error: 'An application with this mobile number already exists. Please contact HR.' });
    }
    if (a === 'login' && req.method === 'POST') {
      await new Promise(r => setTimeout(r, 800));
      if (b.id !== 'hr' || !same(b.password, process.env.HR_PASSWORD)) return out(401, { error: 'Wrong ID or password' });
      const exp = String(Date.now() + 30 * 864e5);
      res.setHeader('Set-Cookie', `hr=${exp}.${sign(exp)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=2592000`);
      return out(200, { ok: true });
    }
    if (a === 'logout') { res.setHeader('Set-Cookie', 'hr=; Path=/; Max-Age=0'); return out(200, { ok: true }); }
    if (!isHR(req)) return out(401, { error: 'Please log in' });
    if (a === 'list') return out(200, {
      rows: await sql('select id,created,stage,data,resume is not null as has_resume from candidates order by id desc'),
      templates: Object.fromEntries((await sql('select k,v from settings')).map(s => [s.k, s.v])) });
    if (a === 'resume') {
      const [c] = await sql('select resume from candidates where id=$1', [+req.query.id]);
      const m = c?.resume?.match(/^data:([^;]+);base64,(.*)$/);
      if (!m) return out(404, { error: 'No resume' });
      res.setHeader('Content-Type', m[1]);
      res.setHeader('Content-Disposition', `attachment; filename="resume-${+req.query.id}.${m[1].split('/')[1]}"`);
      return res.end(Buffer.from(m[2], 'base64'));
    }
    if (a === 'update' && req.method === 'POST') {
      if (!STAGES.includes(b.stage)) return out(400, { error: 'Unknown stage' });
      await sql('update candidates set stage=$1, data=data||$2::jsonb where id=$3', [b.stage, JSON.stringify(b.data || {}), +b.id]);
      return out(200, { ok: true });
    }
    if (a === 'template' && req.method === 'POST' && ['offer','appointment'].includes(b.k)) {
      await sql('insert into settings values($1,$2) on conflict(k) do update set v=$2', [b.k, String(b.v)]);
      return out(200, { ok: true });
    }
    out(404, { error: 'Not found' });
  } catch (e) { console.error(e); out(500, { error: 'Something went wrong. Please try again.' }); }
};
