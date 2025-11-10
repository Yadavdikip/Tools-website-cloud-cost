// Simple Express server to send SMS via Twilio and handle authentication
// Usage: set environment variables TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM
// Run: node server.js  (or npm run api)

import express from 'express'
import cors from 'cors'
import dotenv from 'dotenv'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'
import passport from 'passport'
import { Strategy as GoogleStrategy } from 'passport-google-oauth20'
import { Strategy as LinkedInStrategy } from 'passport-linkedin-oauth2'
import { Strategy as AppleStrategy } from 'passport-apple'

dotenv.config()

const app = express()
app.use(cors())
app.use(express.json())

const PORT = process.env.API_PORT || 4000
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key'

// In-memory user store (for demo purposes; use a database in production)
const users = []

// Passport setup
app.use(passport.initialize())

// Google OAuth Strategy
passport.use(new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: 'http://localhost:4000/auth/google/callback'
}, async (accessToken, refreshToken, profile, done) => {
  try {
    let user = users.find(u => u.googleId === profile.id)
    if (!user) {
      user = {
        id: users.length + 1,
        name: profile.displayName,
        email: profile.emails[0].value,
        googleId: profile.id,
        provider: 'google'
      }
      users.push(user)
    }
    return done(null, user)
  } catch (error) {
    return done(error, null)
  }
}))

// LinkedIn OAuth Strategy
passport.use(new LinkedInStrategy({
  clientID: process.env.LINKEDIN_CLIENT_ID,
  clientSecret: process.env.LINKEDIN_CLIENT_SECRET,
  callbackURL: 'http://localhost:4000/auth/linkedin/callback',
  scope: ['r_emailaddress', 'r_liteprofile']
}, async (accessToken, refreshToken, profile, done) => {
  try {
    let user = users.find(u => u.linkedinId === profile.id)
    if (!user) {
      user = {
        id: users.length + 1,
        name: profile.displayName,
        email: profile.emails[0].value,
        linkedinId: profile.id,
        provider: 'linkedin'
      }
      users.push(user)
    }
    return done(null, user)
  } catch (error) {
    return done(error, null)
  }
}))

// Apple OAuth Strategy
passport.use(new AppleStrategy({
  clientID: process.env.APPLE_CLIENT_ID,
  teamID: process.env.APPLE_TEAM_ID,
  keyID: process.env.APPLE_KEY_ID,
  privateKeyLocation: process.env.APPLE_PRIVATE_KEY_PATH,
  callbackURL: 'http://localhost:4000/auth/apple/callback'
}, async (accessToken, refreshToken, idToken, profile, done) => {
  try {
    let user = users.find(u => u.appleId === profile.id)
    if (!user) {
      user = {
        id: users.length + 1,
        name: profile.displayName || 'Apple User',
        email: profile.email,
        appleId: profile.id,
        provider: 'apple'
      }
      users.push(user)
    }
    return done(null, user)
  } catch (error) {
    return done(error, null)
  }
}))

// Try to import twilio only when available to avoid hard crash if not installed
let twilioClient = null
try {
  const Twilio = (await import('twilio')).default
  if (process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN) {
    twilioClient = Twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN)
  }
} catch (err) {
  console.warn('Twilio SDK not installed or failed to load. SMS sending will be unavailable.')
}

app.get('/ping', (req, res) => res.json({ ok: true }))

// POST /signup
app.post('/signup', async (req, res) => {
  const { name, email, password } = req.body

  if (!name || !email || !password) {
    return res.status(400).json({ error: 'Name, email, and password are required' })
  }

  const existingUser = users.find(user => user.email === email)
  if (existingUser) {
    return res.status(400).json({ error: 'User already exists' })
  }

  const hashedPassword = await bcrypt.hash(password, 10)
  const user = { id: users.length + 1, name, email, password: hashedPassword }
  users.push(user)

  const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET)
  res.json({ token, user: { id: user.id, name: user.name, email: user.email } })
})

// POST /login
app.post('/login', async (req, res) => {
  const { email, password } = req.body

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' })
  }

  const user = users.find(user => user.email === email)
  if (!user) {
    return res.status(400).json({ error: 'Invalid credentials' })
  }

  const isValidPassword = await bcrypt.compare(password, user.password)
  if (!isValidPassword) {
    return res.status(400).json({ error: 'Invalid credentials' })
  }

  const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET)
  res.json({ token, user: { id: user.id, name: user.name, email: user.email } })
})

// Middleware to verify JWT token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization']
  const token = authHeader && authHeader.split(' ')[1] // Bearer TOKEN

  if (!token) {
    return res.status(401).json({ error: 'Access token required' })
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' })
    }
    req.user = user
    next()
  })
}

// POST /calculate
// Body: { operation: 'add'|'subtract'|'multiply'|'divide', a: number, b: number }
// Requires authentication
app.post('/calculate', authenticateToken, (req, res) => {
  const { operation, a, b } = req.body

  if (!operation || typeof a !== 'number' || typeof b !== 'number') {
    return res.status(400).json({ error: 'Missing or invalid fields: operation (string), a (number), b (number)' })
  }

  let result
  switch (operation.toLowerCase()) {
    case 'add':
      result = a + b
      break
    case 'subtract':
      result = a - b
      break
    case 'multiply':
      result = a * b
      break
    case 'divide':
      if (b === 0) {
        return res.status(400).json({ error: 'Division by zero is not allowed' })
      }
      result = a / b
      break
    default:
      return res.status(400).json({ error: 'Invalid operation. Supported: add, subtract, multiply, divide' })
  }

  res.json({ result })
})

// POST /send-sms
// Body: { name, email, message, phone }
app.post('/send-sms', async (req, res) => {
  const { name, email, message, phone } = req.body || {}

  if (!name || !email || !message || !phone) {
    return res.status(400).json({ error: 'Missing required fields: name, email, message, phone' })
  }

  if (!twilioClient) {
    return res.status(500).json({ error: 'Twilio client not configured. Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN.' })
  }

  const from = process.env.TWILIO_FROM
  if (!from) {
    return res.status(500).json({ error: 'TWILIO_FROM not set in environment' })
  }

  try {
    const smsBody = `Contact from ${name} (${email}): ${message}`
    const msg = await twilioClient.messages.create({
      body: smsBody,
      from,
      to: phone
    })

    return res.json({ success: true, sid: msg.sid })
  } catch (err) {
    console.error('Error sending SMS:', err && err.message ? err.message : err)
    return res.status(500).json({ error: 'Failed to send SMS', details: err && err.message })
  }
})

// OAuth Routes
app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'] }))

app.get('/auth/google/callback', passport.authenticate('google', { failureRedirect: '/login' }), (req, res) => {
  const token = jwt.sign({ id: req.user.id, email: req.user.email }, JWT_SECRET)
  res.redirect(`http://localhost:5173/dashboard?token=${token}`)
})

app.get('/auth/linkedin', passport.authenticate('linkedin'))

app.get('/auth/linkedin/callback', passport.authenticate('linkedin', { failureRedirect: '/login' }), (req, res) => {
  const token = jwt.sign({ id: req.user.id, email: req.user.email }, JWT_SECRET)
  res.redirect(`http://localhost:5173/dashboard?token=${token}`)
})

app.get('/auth/apple', passport.authenticate('apple'))

app.get('/auth/apple/callback', passport.authenticate('apple', { failureRedirect: '/login' }), (req, res) => {
  const token = jwt.sign({ id: req.user.id, email: req.user.email }, JWT_SECRET)
  res.redirect(`http://localhost:5173/dashboard?token=${token}`)
})

app.listen(PORT, () => {
  console.log(`API server running on http://localhost:${PORT}`)
  console.log('POST /send-sms to send SMS messages (requires Twilio credentials in env)')
  console.log('OAuth routes: /auth/google, /auth/linkedin, /auth/apple')
})
