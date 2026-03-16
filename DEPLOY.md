# SecureVault — Deployment Guide

## Deploy to the Cloud (Free)

### Option A: Render.com (Recommended — Easiest)

1. **Push to GitHub**
   ```bash
   cd c:\Users\Praful\sicproj
   git init
   git add .
   git commit -m "SecureVault - Secure Cloud Document Sharing"
   ```
   Create a repo on [github.com](https://github.com) and push:
   ```bash
   git remote add origin https://github.com/YOUR_USERNAME/securevault.git
   git branch -M main
   git push -u origin main
   ```

2. **Deploy on Render**
   - Go to [render.com](https://render.com) → Sign up (free)
   - Click **New** → **Web Service**
   - Connect your GitHub repo
   - Render auto-detects `render.yaml` and configures everything
   - Click **Create Web Service**
   - Your app will be live at `https://securevault-XXXX.onrender.com`

### Option B: Railway.app

1. Push to GitHub (same as above)
2. Go to [railway.app](https://railway.app) → Sign up
3. **New Project** → **Deploy from GitHub**
4. Select your repo → Railway auto-detects Node.js
5. Add environment variable: `JWT_SECRET` = any long random string
6. Deploy — live URL provided automatically

### Option C: Vercel

1. Push to GitHub
2. Go to [vercel.com](https://vercel.com) → Import your repo
3. Set Framework Preset to **Other**
4. Add env var `JWT_SECRET`
5. Deploy

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `PORT` | No | Server port (default: 3000, cloud platforms set this automatically) |
| `JWT_SECRET` | Yes (production) | Secret key for JWT tokens. Use a long random string |

## Notes

- Data is stored in `data/` folder as JSON files on the server's filesystem
- For production with heavy usage, consider replacing with MongoDB Atlas (free tier available)
- All encryption happens **client-side** — the server never sees plaintext documents
