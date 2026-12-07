# V-MIND FASHION — Full-Stack E-Commerce Platform

This repository is organized cleanly into separate **frontend** and **backend** applications:

```text
V/
├── frontend/          # Next.js 16 Storefront, Wishlist, Checkout & Admin Console
│   ├── src/
│   ├── public/
│   ├── scripts/
│   └── package.json
├── backend/           # Express.js + MongoDB REST API (JWT + bcrypt, Orders, Reviews, Admin CMS)
│   ├── config/
│   ├── middleware/
│   ├── models/
│   ├── routes/
│   ├── tests/
│   ├── utils/
│   └── package.json
└── package.json       # Workspace orchestration scripts
```

## Quick Start

1. **Configure environment variables**:
   - Copy `backend/.env.example` to `backend/.env` and configure `MONGO_URI` and a strong `JWT_SECRET`.
   - Copy `frontend/.env.example` to `frontend/.env.local` if customizing `NEXT_PUBLIC_API_URL` or `NEXT_PUBLIC_SITE_URL`.

2. **Seed MongoDB & start Backend API (`http://localhost:5000`)**:
   ```bash
   npm run seed
   npm run dev:backend
   ```

3. **Start Frontend App (`http://localhost:3000`)**:
   ```bash
   npm run dev:frontend
   ```

4. **Verification**:
   - Backend test suite: `npm test`
   - Frontend ESLint: `npm run lint`
   - Frontend production build: `npm run build`
