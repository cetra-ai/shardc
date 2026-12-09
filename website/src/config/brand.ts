/**
 * SINGLE SOURCE OF TRUTH FOR BRANDING & COMMERCIAL LINKS
 * ---------------------------------------------------------------------------
 * Changing values in this file renames the entire marketing website
 * (navigation, hero copy, terminal quickstart commands, GitHub Actions YAML,
 * pricing links, FAQ references, metadata, and footer).
 */
export const BRAND = {
  /** Commercial brand name — update here to rename the whole site. */
  name: "shardc",

  /**
   * CLI binary name shown in terminal snippets and CI workflows.
   * Note: the current repository binary is `many-rusts` until renamed.
   */
  cli: "shardc",

  /** Primary product tagline used in metadata and footer. */
  tagline: "Distributed Rust compilation & remote build cache",

  /** Public domain used for install URLs and canonical links. */
  domain: "shardc.dev",

  /** Commercial contact & Enterprise sales email. */
  email: "hello@shardc.dev",

  /** Open-source / self-hosted repository URL. */
  githubUrl: "https://github.com/sebastienchapuis/many-rusts",

  /**
   * Plan CTA destinations — ready to swap in live Stripe Payment Links
   * (e.g. "https://buy.stripe.com/...") without touching any component code.
   */
  checkoutUrls: {
    starter: "#pricing-starter",
    pro: "#pricing-pro",
    enterprise:
      "mailto:hello@shardc.dev?subject=Enterprise%20Dedicated%20Cluster",
  },
} as const;

export type BrandConfig = typeof BRAND;
