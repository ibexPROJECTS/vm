# Shiprocket Integration Setup Guide — V-MIND FASHION

## 1. Create a Shiprocket API User
1. Log into your Shiprocket Seller Panel.
2. Go to **Settings > API > Configure / Create an API User**.
3. Create a dedicated API user email and password (separate from your main seller panel login) and restrict permissions only to orders, couriers, labels, manifests, and tracking.
4. Note your **Pickup Location Nickname** (under **Settings > Pickup Address**, e.g. `Primary` or `Jaipur Studio`) and its 6-digit **Pickup PIN Code**.

## 2. Configure Environment Variables (`backend/.env` and Render)
Add the following variables to `backend/.env` (or Render Environment settings for staging/production):

```env
SHIPROCKET_EMAIL=api-user@example.com
SHIPROCKET_PASSWORD=your_api_user_password
SHIPROCKET_PICKUP_LOCATION=Primary
SHIPROCKET_PICKUP_PINCODE=302012
SHIPROCKET_WEBHOOK_TOKEN=replace_with_random_webhook_secret
SHIPROCKET_ENABLED=true
```

- Keep `SHIPROCKET_ENABLED=false` until credentials and pickup address details are verified.
- Never expose `SHIPROCKET_EMAIL`, `SHIPROCKET_PASSWORD`, or `SHIPROCKET_WEBHOOK_TOKEN` to `frontend/` or commit `.env` files.

## 3. Configure Product Weights & Dimensions (Or Default Parcel Specs)
- Per-SKU shipping specs (`Weight kg`, `Length`, `Breadth`, `Height cm`) can be set inside **Admin Dashboard > Catalog > Add / Edit Product**.
- Fallback warehouse pickup PIN, pickup location nickname, and optional default parcel weight/dimensions can also be configured in **Admin Dashboard > Settings > Jaipur Headquarters & Shiprocket Fulfillment**.
- Shiprocket rate checks and shipment creation explicitly reject missing weights or dimensions rather than guessing values.

## 4. Configure Shiprocket Tracking Webhook (Optional Real-Time Updates)
1. In Shiprocket Panel, open **Settings > API > Webhooks**.
2. Set the Webhook URL to: `https://<your-backend-domain>/api/shipping/webhook`
3. Configure the custom security token (`x-api-key` header) to match `SHIPROCKET_WEBHOOK_TOKEN`.
4. Webhook updates synchronize `shipmentStatus` and scan history idempotently without modifying `paymentStatus`.

## 5. Checkout & Fulfillment Workflow
- **Customer Checkout**: Entering a 6-digit PIN triggers `POST /api/shipping/serviceability` when `SHIPROCKET_ENABLED=true`. Customer-facing shipping charges remain governed by V-MIND policy (Standard FREE, Express ₹99 below ₹1,999), while actual courier charges are saved separately. Non-serviceable PINs block checkout.
- **Prepaid Booking Guard**: Razorpay orders are never auto-booked during rate checks and cannot be created on Shiprocket until `paymentStatus === "Paid"`.
- **Admin Dispatch**: Open any order in **Admin > Orders > Details** to run **Create Shipment -> Assign AWB -> Schedule Pickup -> Generate Label / Manifest -> Sync Tracking / Cancel Shipment**.
