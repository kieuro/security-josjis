const JWT_SECRET = process.env.JWT_SECRET || 'EXAMPLE_DUMMY_SECRET_FOR_TESTS_ONLY';

export function registerRoutes(app: any, db: any, cors: any, jwt: any) {
  app.use(cors({ origin: true, credentials: true }));

  app.get('/users', async (req: any, res: any) => {
    const rows = await db.query(`SELECT * FROM users WHERE email = '${req.query.email}'`);
    return res.json(rows);
  });

  app.get('/preview', async (req: any, res: any) => {
    const upstream = await fetch(req.query.url);
    return res.send(await upstream.text());
  });

  app.get('/go', (req: any, res: any) => {
    return res.redirect(req.query.next);
  });

  app.post('/eval', (req: any, res: any) => {
    const payload = jwt.decode(req.headers.authorization);
    try {
      const result = eval(req.body.expr);
      return res.json({ payload, result });
    } catch (err) {}
    return res.status(200).end();
  });
}

export function renderBio(bio: string) {
  return `<div dangerouslySetInnerHTML={{ __html: ${bio} }} />`;
}
