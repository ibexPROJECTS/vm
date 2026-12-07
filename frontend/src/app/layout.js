import "./compiled-tailwind.css";
import "./ecommerce.css";
import { CartProvider } from "@/context/CartContext";
import StoreLayoutWrapper from "@/components/StoreLayoutWrapper";

const SITE_URL =
  process.env.NEXT_PUBLIC_SITE_URL || "https://vm-brown.vercel.app";

export const metadata = {
  metadataBase: new URL(SITE_URL),
  title: {
    default: "V-MIND FASHION | Contemporary Indian Streetwear & Apparel",
    template: "%s | V-MIND FASHION"
  },
  description:
    "Official store of V-MIND FASHION. Reimagining street style with premium 240+ GSM cotton, textured waffle knits, clasp hoodies, and canvas outerwear crafted in Jaipur, India.",
  keywords:
    "V-MIND FASHION, Indian streetwear, oversized t-shirts, waffle tees, hoodies, cargo trousers, Jaipur",
  openGraph: {
    type: "website",
    locale: "en_IN",
    url: SITE_URL,
    siteName: "V-MIND FASHION",
    title: "V-MIND FASHION | Contemporary Indian Streetwear & Apparel",
    description:
      "Heavyweight 240+ GSM combed cotton streetwear, waffle knits, clasp hoodies & outerwear crafted in Jaipur.",
    images: [
      {
        url: "/products/sku-01/image_1.jpg",
        width: 1200,
        height: 1200,
        alt: "V-MIND FASHION Heavyweight Streetwear"
      }
    ]
  },
  twitter: {
    card: "summary_large_image",
    title: "V-MIND FASHION | Contemporary Indian Streetwear",
    description:
      "Heavyweight 240+ GSM cotton tees, waffle knits, hoodies & relaxed cargos crafted in Jaipur.",
    images: ["/products/sku-01/image_1.jpg"]
  },
  robots: {
    index: true,
    follow: true
  },
  icons: {
    icon: "/brand/vmind_emblem.png",
    shortcut: "/brand/vmind_emblem.png",
    apple: "/brand/vmind_emblem.png"
  }
};

export default function RootLayout({ children }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <link rel="icon" href="/brand/vmind_emblem.png" type="image/png" />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=Montserrat:wght@400;500;600;700;800&display=swap"
          rel="stylesheet"
        />
      </head>
      <body suppressHydrationWarning className="font-sans min-h-screen flex flex-col bg-white text-neutral-900 selection:bg-[#11716c] selection:text-white">
        <CartProvider>
          <StoreLayoutWrapper>{children}</StoreLayoutWrapper>
        </CartProvider>
      </body>
    </html>
  );
}
