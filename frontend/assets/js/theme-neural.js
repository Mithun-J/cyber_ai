
(function initThemeAndNeuralNet() {
  const THEME_KEY = "cybershield_theme_v1";

  function applyTheme(theme) {
    const clean = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", clean);
    try {
      localStorage.setItem(THEME_KEY, clean);
    } catch {
      // Ignore storage errors
    }
    const btn = document.getElementById("theme-toggle-btn");
    if (btn) {
      btn.setAttribute("aria-label", clean === "dark" ? "Switch to light theme" : "Switch to dark theme");
      btn.setAttribute("title", clean === "dark" ? "Switch to light theme" : "Switch to dark theme");
      btn.dataset.mode = clean;
      const lbl = btn.querySelector(".theme-label");
      if (lbl) lbl.textContent = clean === "dark" ? "Light" : "Dark";
      const sun = btn.querySelector(".icon-sun");
      const moon = btn.querySelector(".icon-moon");
      if (sun) sun.style.display = clean === "dark" ? "block" : "none";
      if (moon) moon.style.display = clean === "light" ? "block" : "none";
    }
  }

  // Apply persisted theme immediately to avoid flash
  let saved = "dark";
  try {
    saved = localStorage.getItem(THEME_KEY) || "dark";
  } catch {
    saved = "dark";
  }
  applyTheme(saved);

  document.addEventListener("DOMContentLoaded", () => {
    applyTheme(document.documentElement.getAttribute("data-theme") || saved);

    const btn = document.getElementById("theme-toggle-btn");
    if (btn) {
      btn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme") || "dark";
        applyTheme(current === "dark" ? "light" : "dark");
      });
    }

    // Inline expanding Arc Reactor navigation capsule (works across all 4 pages)
    const arcBtn = document.getElementById("arc-menu-btn");
    const navCapsule = document.getElementById("nav-capsule");
    if (arcBtn && navCapsule) {
      function setArcOpen(open) {
        arcBtn.setAttribute("aria-expanded", String(open));
        navCapsule.classList.toggle("is-open", open);
        arcBtn.classList.toggle("is-open", open);
      }

      arcBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        const isOpen = arcBtn.getAttribute("aria-expanded") === "true";
        setArcOpen(!isOpen);
      });

      document.addEventListener("click", (e) => {
        if (!navCapsule.contains(e.target)) {
          setArcOpen(false);
        }
      });

      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") setArcOpen(false);
      });

      window.addEventListener("pageshow", () => setArcOpen(false));
    }

    const canvas = document.getElementById("neural-bg");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0;
    let height = 0;
    let nodes = [];
    let glyphs = [];
    let pulses = [];
    let ripples = [];
    let nebulae = [];
    let rafId = null;

    // Track cursor for subtle gravity pull and synapse links
    const pointer = { x: -9999, y: -9999, active: false };

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = width + "px";
      canvas.style.height = height + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // Soft drifting glowing nebula clouds (used prominently in light mode)
      nebulae = [
        { x: width * 0.16, y: height * 0.18, r: Math.max(width, height) * 0.42, vx: 0.14, vy: 0.08, hue: "rose" },
        { x: width * 0.84, y: height * 0.2, r: Math.max(width, height) * 0.4, vx: -0.11, vy: 0.1, hue: "blue" },
        { x: width * 0.52, y: height * 0.56, r: Math.max(width, height) * 0.44, vx: 0.09, vy: -0.09, hue: "violet" },
        { x: width * 0.26, y: height * 0.84, r: Math.max(width, height) * 0.36, vx: -0.08, vy: -0.07, hue: "aqua" },
      ];

      // Node density with balanced hues (silver/steel + restrained crimson in dark, glowing nebula in light)
      const target = Math.max(32, Math.min(72, Math.floor((width * height) / 21000)));
      nodes = [];
      for (let i = 0; i < target; i++) {
        const roll = Math.random();
        const hue = roll < 0.22 ? "primary" : roll < 0.58 ? "secondary" : "tertiary";
        const isHub = Math.random() < 0.24;
        nodes.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.45,
          vy: (Math.random() - 0.5) * 0.45,
          r: isHub ? 2.6 + Math.random() * 1.4 : 1.5 + Math.random() * 1.2,
          hub: isHub,
          hue,
          phase: Math.random() * Math.PI * 2,
        });
      }

      // Floating cyber shields and hex rings drifting gently in background
      const glyphCount = Math.max(5, Math.min(10, Math.floor(width / 170)));
      glyphs = [];
      for (let i = 0; i < glyphCount; i++) {
        glyphs.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.16,
          vy: -0.08 - Math.random() * 0.14,
          size: 16 + Math.random() * 18,
          angle: Math.random() * Math.PI * 2,
          spin: (Math.random() - 0.5) * 0.005,
          kind: i % 2 === 0 ? "shield" : "hex",
          hue: i % 2 === 0 ? "primary" : "secondary",
        });
      }
      pulses = [];
    }

    function paletteFor(isLight) {
      if (isLight) {
        // Luminous glowing nebula light palette: magenta-rose, electric cerulean, cosmic violet
        return {
          primary: "225, 45, 118",
          secondary: "46, 126, 232",
          tertiary: "118, 86, 238",
          edgeAlpha: 0.3,
          glowAlpha: 0.36,
        };
      }
      // Disciplined red & black dark palette: mostly silver-ash & steel with sharp crimson accents
      return {
        primary: "230, 57, 70",
        secondary: "164, 178, 198",
        tertiary: "118, 124, 138",
        edgeAlpha: 0.22,
        glowAlpha: 0.26,
      };
    }

    function drawShield(x, y, s, color) {
      ctx.save();
      ctx.translate(x, y);
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.6);
      ctx.lineTo(s * 0.48, -s * 0.34);
      ctx.lineTo(s * 0.48, s * 0.08);
      ctx.quadraticCurveTo(s * 0.42, s * 0.46, 0, s * 0.66);
      ctx.quadraticCurveTo(-s * 0.42, s * 0.46, -s * 0.48, s * 0.08);
      ctx.lineTo(-s * 0.48, -s * 0.34);
      ctx.closePath();
      ctx.stroke();

      // Tiny inner core dot
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(0, 0, 1.8, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }

    function drawHex(x, y, s, angle, color) {
      ctx.save();
      ctx.translate(x, y);
      ctx.rotate(angle);
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.1;
      ctx.beginPath();
      for (let k = 0; k < 6; k++) {
        const a = (Math.PI / 3) * k;
        const px = Math.cos(a) * s * 0.55;
        const py = Math.sin(a) * s * 0.55;
        if (k === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.stroke();
      ctx.restore();
    }

    function spawnPulse(a, b, hue) {
      if (pulses.length >= 18) return;
      pulses.push({
        ax: a.x,
        ay: a.y,
        bx: b.x,
        by: b.y,
        t: 0,
        speed: 0.005 + Math.random() * 0.0055,
        hue,
      });
    }

    function drawFrame(animate, timeMs) {
      const isLight = document.documentElement.getAttribute("data-theme") === "light";
      const pal = paletteFor(isLight);
      const maxDist = Math.min(200, Math.max(135, width * 0.145));
      const gravDist = 200;

      ctx.clearRect(0, 0, width, height);

      // Paint drifting luminous nebula glow clouds in light mode
      if (isLight && nebulae.length) {
        const cloudColors = {
          rose: "244, 114, 172",
          blue: "86, 168, 250",
          violet: "152, 122, 248",
          aqua: "72, 210, 228",
        };
        for (let i = 0; i < nebulae.length; i++) {
          const nb = nebulae[i];
          if (animate) {
            nb.x += nb.vx;
            nb.y += nb.vy;
            if (nb.x < width * 0.05 || nb.x > width * 0.95) nb.vx *= -1;
            if (nb.y < height * 0.05 || nb.y > height * 0.95) nb.vy *= -1;
          }
          const rgb = cloudColors[nb.hue];
          const grad = ctx.createRadialGradient(nb.x, nb.y, 0, nb.x, nb.y, nb.r);
          grad.addColorStop(0, `rgba(${rgb}, 0.24)`);
          grad.addColorStop(0.45, `rgba(${rgb}, 0.11)`);
          grad.addColorStop(1, `rgba(${rgb}, 0)`);
          ctx.fillStyle = grad;
          ctx.beginPath();
          ctx.arc(nb.x, nb.y, nb.r, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // Draw drifting cyber shield and hex glyphs first (deep layer)
      for (let i = 0; i < glyphs.length; i++) {
        const g = glyphs[i];
        if (animate) {
          g.x += g.vx;
          g.y += g.vy;
          g.angle += g.spin;
          if (g.y < -40) {
            g.y = height + 40;
            g.x = Math.random() * width;
          }
          if (g.x < -40) g.x = width + 40;
          if (g.x > width + 40) g.x = -40;
        }
        const alpha = isLight ? 0.17 : 0.12;
        const col = `rgba(${pal[g.hue]}, ${alpha})`;
        if (g.kind === "shield") drawShield(g.x, g.y, g.size, col);
        else drawHex(g.x, g.y, g.size, g.angle, col);
      }

      // Move nodes with soft cursor gravity
      if (animate) {
        for (let i = 0; i < nodes.length; i++) {
          const n = nodes[i];
          if (pointer.active) {
            const dx = pointer.x - n.x;
            const dy = pointer.y - n.y;
            const d = Math.hypot(dx, dy);
            if (d > 28 && d < gravDist) {
              const pull = (1 - d / gravDist) * 0.032;
              n.vx += (dx / d) * pull;
              n.vy += (dy / d) * pull;
            }
          }

          // Gentle speed cap so motion stays smooth and calm
          const speed = Math.hypot(n.vx, n.vy);
          if (speed > 1.15) {
            n.vx *= 0.96;
            n.vy *= 0.96;
          }

          n.x += n.vx;
          n.y += n.vy;
          if (n.x < 0 || n.x > width) {
            n.vx *= -1;
            n.x = Math.max(0, Math.min(width, n.x));
          }
          if (n.y < 0 || n.y > height) {
            n.vy *= -1;
            n.y = Math.max(0, Math.min(height, n.y));
          }
        }
      }

      // Draw glowing synaptic links
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * pal.edgeAlpha;
            const rgb = pal[a.hue];
            ctx.strokeStyle = `rgba(${rgb}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = a.hub || b.hub ? 1.55 : 1.15;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();

            if (animate && Math.random() < 0.0032) {
              spawnPulse(a, b, a.hue);
            }
          }
        }

        // Draw gravity tether lines to active cursor
        if (pointer.active) {
          const dx = pointer.x - a.x;
          const dy = pointer.y - a.y;
          const pd = Math.hypot(dx, dy);
          if (pd < gravDist) {
            const alpha = (1 - pd / gravDist) * (isLight ? 0.2 : 0.26);
            ctx.strokeStyle = `rgba(${pal[a.hue]}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1.25;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.stroke();
          }
        }
      }

      // Draw soft cursor gravity ring
      if (pointer.active) {
        const gGrad = ctx.createRadialGradient(pointer.x, pointer.y, 0, pointer.x, pointer.y, 92);
        gGrad.addColorStop(0, `rgba(${pal.primary}, ${isLight ? 0.08 : 0.11})`);
        gGrad.addColorStop(1, "rgba(0, 0, 0, 0)");
        ctx.fillStyle = gGrad;
        ctx.beginPath();
        ctx.arc(pointer.x, pointer.y, 92, 0, Math.PI * 2);
        ctx.fill();
      }

      // Draw smooth, slower glowing energy flows along edges
      if (animate) {
        const nextPulses = [];
        for (let i = 0; i < pulses.length; i++) {
          const p = pulses[i];
          p.t += p.speed;
          if (p.t < 1.08) {
            const clampedHead = Math.min(1, p.t);
            const easedHead = 0.5 - 0.5 * Math.cos(clampedHead * Math.PI);
            const tailRaw = Math.max(0, clampedHead - 0.36);
            const easedTail = 0.5 - 0.5 * Math.cos(tailRaw * Math.PI);

            const px = p.ax + (p.bx - p.ax) * easedHead;
            const py = p.ay + (p.by - p.ay) * easedHead;
            const tx = p.ax + (p.bx - p.ax) * easedTail;
            const ty = p.ay + (p.by - p.ay) * easedTail;
            const fade = p.t > 0.85 ? Math.max(0, (1.08 - p.t) / 0.23) : Math.min(1, p.t / 0.14);
            const rgb = pal[p.hue];

            if (Math.hypot(px - tx, py - ty) > 2) {
              // Outer soft glow stream
              const outerGrad = ctx.createLinearGradient(tx, ty, px, py);
              outerGrad.addColorStop(0, `rgba(${rgb}, 0)`);
              outerGrad.addColorStop(0.65, `rgba(${rgb}, ${(isLight ? 0.14 : 0.2) * fade})`);
              outerGrad.addColorStop(1, `rgba(${rgb}, ${(isLight ? 0.34 : 0.44) * fade})`);
              ctx.save();
              ctx.lineCap = "round";
              ctx.strokeStyle = outerGrad;
              ctx.lineWidth = 4.6;
              ctx.beginPath();
              ctx.moveTo(tx, ty);
              ctx.lineTo(px, py);
              ctx.stroke();

              // Crisp inner flowing core
              const coreGrad = ctx.createLinearGradient(tx, ty, px, py);
              coreGrad.addColorStop(0, `rgba(${rgb}, 0)`);
              coreGrad.addColorStop(0.55, `rgba(${rgb}, ${(isLight ? 0.34 : 0.44) * fade})`);
              coreGrad.addColorStop(1, `rgba(${rgb}, ${(isLight ? 0.72 : 0.9) * fade})`);
              ctx.strokeStyle = coreGrad;
              ctx.lineWidth = 1.7;
              ctx.beginPath();
              ctx.moveTo(tx, ty);
              ctx.lineTo(px, py);
              ctx.stroke();
              ctx.restore();
            }

            // Soft glowing orb at the front of the flow
            const headR = isLight ? 7.5 : 9;
            const halo = ctx.createRadialGradient(px, py, 0, px, py, headR);
            halo.addColorStop(0, `rgba(${rgb}, ${(isLight ? 0.52 : 0.72) * fade})`);
            halo.addColorStop(0.45, `rgba(${rgb}, ${(isLight ? 0.18 : 0.26) * fade})`);
            halo.addColorStop(1, `rgba(${rgb}, 0)`);
            ctx.fillStyle = halo;
            ctx.beginPath();
            ctx.arc(px, py, headR, 0, Math.PI * 2);
            ctx.fill();

            nextPulses.push(p);
          }
        }
        pulses = nextPulses;
      }

      // Draw click radar ripples
      if (animate && ripples.length) {
        const nextRipples = [];
        for (let i = 0; i < ripples.length; i++) {
          const rp = ripples[i];
          rp.r += 2.8;
          rp.a -= 0.018;
          if (rp.a > 0) {
            ctx.strokeStyle = `rgba(${pal.primary}, ${rp.a.toFixed(3)})`;
            ctx.lineWidth = 1.6;
            ctx.beginPath();
            ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
            ctx.stroke();
            nextRipples.push(rp);
          }
        }
        ripples = nextRipples;
      }

      // Draw nodes with soft radial halos
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        const rgb = pal[n.hue];
        const pulse = n.hub ? 0.86 + 0.14 * Math.sin(timeMs * 0.0024 + n.phase) : 1;
        const glowRadius = n.hub ? n.r * (isLight ? 6.2 : 4.8) * pulse : n.r * (isLight ? 3.8 : 2.9);

        const halo = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, glowRadius);
        halo.addColorStop(0, `rgba(${rgb}, ${(pal.glowAlpha * pulse).toFixed(3)})`);
        halo.addColorStop(1, `rgba(${rgb}, 0)`);
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(n.x, n.y, glowRadius, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = `rgba(${rgb}, ${isLight ? 0.72 : 0.72})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    let running = false;

    function loop(timeMs) {
      if (!running) return;
      if (!document.hidden) {
        drawFrame(true, timeMs || 0);
      }
      rafId = requestAnimationFrame(loop);
    }

    function startLoop() {
      if (reduceMotion) {
        drawFrame(false, 0);
        return;
      }
      if (!running) {
        running = true;
        rafId = requestAnimationFrame(loop);
      }
    }

    function stopLoop() {
      running = false;
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    window.addEventListener("pointermove", (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.active = true;
    }, { passive: true });

    window.addEventListener("pointerleave", () => {
      pointer.active = false;
    }, { passive: true });

    window.addEventListener("pointerdown", (e) => {
      if (!reduceMotion && ripples.length < 5) {
        ripples.push({ x: e.clientX, y: e.clientY, r: 8, a: 0.55 });
      }
    }, { passive: true });

    resize();
    window.addEventListener("resize", () => {
      resize();
      if (reduceMotion) drawFrame(false, 0);
    });

    startLoop();

    // Restart animation & sync theme cleanly when returning via Back/Forward (bfcache)
    window.addEventListener("pageshow", () => {
      try {
        applyTheme(localStorage.getItem(THEME_KEY) || "dark");
      } catch {
        // Ignore
      }
      startLoop();
    });

    window.addEventListener("pagehide", () => {
      stopLoop();
    });

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        stopLoop();
      } else {
        startLoop();
      }
    });
  });
})();
