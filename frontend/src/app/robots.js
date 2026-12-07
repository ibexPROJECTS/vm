export default function robots() {
  const siteUrl =
    process.env.NEXT_PUBLIC_SITE_URL || "https://vm-brown.vercel.app";

  return {
    rules: [
      {
        userAgent: "*",
        allow: ["/", "/shop", "/products/", "/wishlist", "/contact"],
        disallow: ["/admin", "/checkout", "/api/"]
      }
    ],
    sitemap: `${siteUrl}/sitemap.xml`
  };
}
