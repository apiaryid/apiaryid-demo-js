import path from 'node:path'
import { fileURLToPath } from 'node:url'
import express from 'express'
import { authRouter, oidc } from './auth.ts'
import { config } from './config.ts'
import { pagesRouter } from './pages.ts'
import { sessions } from './session.ts'

const rootDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')

const app = express()

// Server-rendered EJS pages out of ./views, static assets (the stylesheet) out of ./public.
app.set('view engine', 'ejs')
app.set('views', path.join(rootDir, 'views'))
app.use(express.static(path.join(rootDir, 'public')))

// A reverse proxy may sit in front of this in production (e.g. Azure App Service). Trust its
// forwarded headers so express-session reads the real scheme when deciding to set a Secure cookie.
// Harmless with no proxy in local dev.
app.set('trust proxy', 1)

app.use(sessions)

app.use('/auth', authRouter)
app.use('/', pagesRouter)

app.get('/healthz', (_req, res) => res.json({ ok: true }))

app.listen(config.port, () => {
  console.log(`[demo] listening on http://localhost:${config.port}`)
  console.log(`[demo] app origin  ${config.appOrigin}`)
  console.log(`[demo] issuer      ${oidc.serverMetadata().issuer}`)
  console.log(`[demo] client_id   ${config.clientId} (public, no secret — PKCE only)`)
})
