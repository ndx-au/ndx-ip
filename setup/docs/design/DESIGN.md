---
name: NDX-IP Setup
colors:
  surface: '#fbf9f4'
  surface-dim: '#dbdad5'
  surface-bright: '#fbf9f4'
  surface-container-lowest: '#ffffff'
  surface-container-low: '#f5f3ee'
  surface-container: '#f0eee9'
  surface-container-high: '#eae8e3'
  surface-container-highest: '#e4e2dd'
  on-surface: '#1b1c19'
  on-surface-variant: '#3f4949'
  inverse-surface: '#30312e'
  inverse-on-surface: '#f2f1ec'
  outline: '#6f7979'
  outline-variant: '#bec9c8'
  surface-tint: '#0a696c'
  primary: '#005154'
  on-primary: '#ffffff'
  primary-container: '#0f6b6e'
  on-primary-container: '#9ce9ec'
  inverse-primary: '#87d3d6'
  secondary: '#9b4500'
  on-secondary: '#ffffff'
  secondary-container: '#fd8a42'
  on-secondary-container: '#682c00'
  tertiary: '#3f4a4b'
  on-tertiary: '#ffffff'
  tertiary-container: '#576262'
  on-tertiary-container: '#d1dddd'
  error: '#ba1a1a'
  on-error: '#ffffff'
  error-container: '#ffdad6'
  on-error-container: '#93000a'
  primary-fixed: '#a3f0f3'
  primary-fixed-dim: '#87d3d6'
  on-primary-fixed: '#002021'
  on-primary-fixed-variant: '#004f52'
  secondary-fixed: '#ffdbca'
  secondary-fixed-dim: '#ffb68e'
  on-secondary-fixed: '#331200'
  on-secondary-fixed-variant: '#763300'
  tertiary-fixed: '#d9e5e5'
  tertiary-fixed-dim: '#bdc9c9'
  on-tertiary-fixed: '#131d1e'
  on-tertiary-fixed-variant: '#3e4949'
  background: '#fbf9f4'
  on-background: '#1b1c19'
  surface-variant: '#e4e2dd'
typography:
  headline-lg:
    fontFamily: Plus Jakarta Sans
    fontSize: 36px
    fontWeight: '700'
    lineHeight: 44px
    letterSpacing: -0.02em
  headline-lg-mobile:
    fontFamily: Plus Jakarta Sans
    fontSize: 28px
    fontWeight: '700'
    lineHeight: 36px
    letterSpacing: -0.015em
  headline-md:
    fontFamily: Plus Jakarta Sans
    fontSize: 24px
    fontWeight: '600'
    lineHeight: 32px
    letterSpacing: -0.01em
  headline-sm:
    fontFamily: Plus Jakarta Sans
    fontSize: 18px
    fontWeight: '600'
    lineHeight: 26px
  body-lg:
    fontFamily: Plus Jakarta Sans
    fontSize: 16px
    fontWeight: '400'
    lineHeight: 26px
  body-md:
    fontFamily: Plus Jakarta Sans
    fontSize: 14px
    fontWeight: '400'
    lineHeight: 22px
  body-sm:
    fontFamily: Plus Jakarta Sans
    fontSize: 13px
    fontWeight: '400'
    lineHeight: 20px
  label-lg:
    fontFamily: Plus Jakarta Sans
    fontSize: 14px
    fontWeight: '600'
    lineHeight: 20px
  label-md:
    fontFamily: Plus Jakarta Sans
    fontSize: 12px
    fontWeight: '600'
    lineHeight: 16px
    letterSpacing: 0.02em
  mono-md:
    fontFamily: JetBrains Mono
    fontSize: 14px
    fontWeight: '500'
    lineHeight: 20px
  mono-sm:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 18px
rounded:
  sm: 0.25rem
  DEFAULT: 0.5rem
  md: 0.75rem
  lg: 1rem
  xl: 1.5rem
  full: 9999px
spacing:
  gutter: 1.5rem
  margin: 2rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 1rem
  space-lg: 1.5rem
  space-xl: 2.5rem
---

## Brand & Style

This design system is crafted for a local web application that guides first-time users through private network configuration. The brand personality is calm, trustworthy, and approachable—demystifying technical setup steps without feeling sterile or intimidating.

- **Target Audience:** First-time users configuring a private network in a local environment, who benefit from clear visual hierarchy, reassuring feedback, and zero ambiguity.
- **Emotional Response:** Confidence, clarity, and calm focus. Every screen should feel like a well-organized, tactile worksheet rather than a dense engineering console.
- **Design Style:** A blend of **Minimalism** and **Tactile / Restrained Modernism**. It pairs generous whitespace and crisp typographic hierarchy with a warm paper-like canvas, subtle stone borders, and restrained elevation that gives interactive cards a grounded, physical presence.

## Colors

The palette is anchored in warm, low-glare neutrals paired with a calm, trustworthy deep teal primary action color and a warm amber status accent.

- **Canvas & Surfaces:**
  - **Paper Canvas (`#F8F6F1`):** Warm off-white background that reduces eye strain during focused setup tasks.
  - **Elevated Card (`#FFFFFF`):** Crisp white surfaces for primary wizard steps, form containers, and interactive panels.
  - **Warm Stone Border (`#DDD8CE`):** Subtle, low-contrast structural dividers and card outlines.
- **Typography & Ink:**
  - **Primary Ink (`#18222D`):** Deep slate for headings, body copy, and primary labels, ensuring high contrast against both `#F8F6F1` and `#FFFFFF`.
  - **Secondary Ink (`#4A5866`):** Muted slate for helper text, step descriptions, and secondary metadata.
- **Interactive & Semantic Accents:**
  - **Primary Deep Teal (`#0F6B6E`):** Used for primary buttons, active step indicators, selected states, and accessible focus rings (`2px solid #0F6B6E` with `2px` offset).
  - **Soft Teal Tint (`#E6F2F2`):** Used for safe sandbox/demo highlights, informational callouts, and subtle hover or active container backgrounds.
  - **Warm Amber (`#B45309`):** Reserved for status indicators, pending states, and gentle warnings that require user attention without inducing alarm.

## Typography

The design system pairs **Plus Jakarta Sans**—a clean, approachable geometric sans-serif—with **JetBrains Mono** for technical network identifiers.

- **Hierarchy & Readability:** Generous line heights (`1.5x` to `1.6x` on body copy) and clear weight contrast between `600`/`700` headings and `400` body text make step-by-step instructions effortless to scan.
- **Technical Clarity:** Use `mono-md` and `mono-sm` (JetBrains Mono) exclusively for IP addresses, CIDR blocks, subnet masks, and sample network labels so users can distinguish literal values from instructional prose at a glance.
- **Responsive Scaling:** On mobile viewports, `headline-lg` scales down to `headline-lg-mobile` (`28px`) to prevent awkward wrapping while preserving clear visual hierarchy.

## Layout & Spacing

The layout uses a **Fixed Grid** centered within the warm paper canvas, keeping the user's attention locked on a single, focused wizard flow rather than sprawling across wide monitors.

- **Grid & Container:** A 12-column grid constrained to a maximum content width of `960px` (or `680px` for single-column wizard steps), with `24px` (`1.5rem`) gutters and `32px` (`2rem`) outer margins on desktop.
- **Spacing Rhythm:** Generous internal padding (`space-lg` to `space-xl`) inside elevated cards gives each setup step breathing room, while `space-sm` and `space-md` maintain tight, logical grouping between form labels, inputs, and helper text.
- **Responsive Adaptation:**
  - **Desktop (`>= 1024px`):** Centered wizard card with optional side-by-side summary or sandbox preview panels.
  - **Tablet (`768px - 1023px`):** Maintains `1.5rem` gutters and `1.5rem` outer margins; multi-column summary panels stack cleanly below the primary step card.
  - **Mobile (`< 768px`):** Collapses to a single-column flow with `1rem` outer margins and `1rem` gutters, keeping primary actions full-width for easy thumb reach.

## Elevation & Depth

Visual hierarchy is achieved through a combination of **Low-Contrast Outlines** and **Restrained Ambient Shadows**, creating a tactile, paper-on-desk feel without heavy drop shadows.

- **Surface Separation:** The `#FFFFFF` elevated cards sit above the `#F8F6F1` paper canvas, framed by a crisp `1px solid #DDD8CE` warm stone border.
- **Ambient Shadows:** Primary cards use a subtle, diffused shadow (`0 2px 8px rgba(24, 34, 45, 0.04), 0 1px 2px rgba(24, 34, 45, 0.03)`) tinted with the deep slate ink color rather than pure black.
- **Interactive Lift:** Hovering over selectable cards or primary buttons gently deepens the shadow and shifts the border toward `#0F6B6E`, providing quiet tactile confirmation.

## Shapes

The design system uses a **Rounded (`2`)** shape language (`0.5rem` / `8px` base radius, `1rem` / `16px` for `rounded-lg` cards), softening the technical nature of network configuration.

- **Cards & Containers:** Use `1rem` (`16px`) border radius on primary wizard cards and sandbox callout boxes.
- **Inputs & Buttons:** Use `0.5rem` (`8px`) border radius on form fields, buttons, and monospace code badges for a friendly yet structured appearance.
- **Status Pills:** Use full pill rounding (`9999px`) for compact status badges and step indicators.

## Components

All interactive components must display a visible, accessible focus ring (`2px solid #0F6B6E` with `2px` offset) when navigated via keyboard.

- **Buttons:**
  - **Primary:** Solid `#0F6B6E` background, `#FFFFFF` text, `label-lg` typography, `0.5rem` radius, and `space-sm` (`0.5rem`) vertical / `space-lg` (`1.5rem`) horizontal padding.
  - **Secondary:** `#FFFFFF` background, `1px solid #DDD8CE` border, `#18222D` text, with a subtle `#F8F6F1` hover fill.
  - **Ghost / Link:** Transparent background with `#0F6B6E` text and underline on hover.
- **Cards:**
  - **Wizard Step Card:** `#FFFFFF` background, `1px solid #DDD8CE` border, `1rem` radius, `space-xl` (`2.5rem`) padding, and restrained ambient shadow.
  - **Sandbox / Demo Callout:** `#E6F2F2` soft teal tint background, `1px solid` subtle teal border, `0.5rem` radius, used to highlight safe, non-destructive preview values.
- **Input Fields:**
  - `#FFFFFF` background, `1px solid #DDD8CE` border, `0.5rem` radius, `space-sm` to `space-md` padding.
  - Use `mono-md` (JetBrains Mono) inside inputs when collecting IP addresses or CIDR ranges, with `#4A5866` placeholder text.
- **Chips & Status Badges:**
  - Compact pill-shaped badges using `label-md` or `mono-sm`.
  - **Amber Status:** Soft amber tint background with `#B45309` text and a `6px` circular indicator dot for pending or attention-needed states.
  - **Teal Active/Safe:** `#E6F2F2` background with `#0F6B6E` text for verified or sandboxed states.
- **Checkboxes & Radio Buttons:**
  - `18px`–`20px` controls with `1.5px solid #DDD8CE` borders in their resting state, transitioning to solid `#0F6B6E` fill with `#FFFFFF` check/dot when selected.
- **Lists (Wizard Stepper & Network Summary):**
  - Clean vertical lists separated by `1px solid #DDD8CE` hairline dividers, pairing `body-md` labels on the left with `mono-md` network values aligned on the right.