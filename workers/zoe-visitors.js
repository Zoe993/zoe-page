export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== '/__visitors') return new Response('not found', { status: 404 });
    const day = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Shanghai' }).format(new Date());
    const ip = request.headers.get('CF-Connecting-IP') || '';
    const ua = request.headers.get('User-Agent') || '';
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(day + '|' + ip + '|' + ua));
    const hash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS visitors (day TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY (day, hash))').run();
    await env.DB.prepare('INSERT OR IGNORE INTO visitors (day, hash) VALUES (?, ?)').bind(day, hash).run();
    await env.DB.prepare("DELETE FROM visitors WHERE day < date(?, '-7 days')").bind(day).run();
    const row = await env.DB.prepare('SELECT COUNT(*) AS c FROM visitors WHERE day = ?').bind(day).first();
    return Response.json({ day, count: row.c }, { headers: { 'Cache-Control': 'no-store' } });
  }
};
