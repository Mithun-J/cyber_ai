/* Dark/light theme toggle and background neural network animation */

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

  // Apply persisted theme immediately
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

    // ---------- Animated AI Neural-Network Canvas ----------
    const canvas = document.getElementById("neural-bg");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0;
    let height = 0;
    let nodes = [];
    let pulses = [];
    let rafId = null;

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = width + "px";
      canvas.style.height = height + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // Keep node count balanced for crisp performance at every screen size
      const target = Math.max(24, Math.min(58, Math.floor((width * height) / 28000)));
      nodes = [];
      for (let i = 0; i < target; i++) {
        nodes.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.34,
          vy: (Math.random() - 0.5) * 0.34,
          r: 1.4 + Math.random() * 1.8,
        });
      }
      pulses = [];
    }

    function spawnPulse(a, b) {
      if (pulses.length >= 14) return;
      pulses.push({ ax: a.x, ay: a.y, bx: b.x, by: b.y, t: 0, speed: 0.012 + Math.random() * 0.014 });
    }

    function drawFrame(animate) {
      const isLight = document.documentElement.getAttribute("data-theme") === "light";
      const nodeColor = isLight ? "rgba(4, 138, 124, 0.42)" : "rgba(20, 241, 217, 0.55)";
      const lineRgb = isLight ? "4, 138, 124" : "20, 241, 217";
      const pulseColor = isLight ? "rgba(4, 110, 99, 0.85)" : "rgba(20, 241, 217, 0.95)";
      const maxDist = Math.min(185, Math.max(125, width * 0.13));

      ctx.clearRect(0, 0, width, height);

      if (animate) {
        for (let i = 0; i < nodes.length; i++) {
          const n = nodes[i];
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < 0 || n.x > width) n.vx *= -1;
          if (n.y < 0 || n.y > height) n.vy *= -1;
        }
      }

      // Draw synaptic edges
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * (isLight ? 0.16 : 0.22);
            ctx.strokeStyle = `rgba(${lineRgb}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();

            if (animate && Math.random() < 0.0012) {
              spawnPulse(a, b);
            }
          }
        }
      }

      // Draw traveling neural signal pulses
      if (animate) {
        const nextPulses = [];
        for (let i = 0; i < pulses.length; i++) {
          const p = pulses[i];
          p.t += p.speed;
          if (p.t < 1) {
            const px = p.ax + (p.bx - p.ax) * p.t;
            const py = p.ay + (p.by - p.ay) * p.t;
            ctx.fillStyle = pulseColor;
            ctx.beginPath();
            ctx.arc(px, py, 2.3, 0, Math.PI * 2);
            ctx.fill();
            nextPulses.push(p);
          }
        }
        pulses = nextPulses;
      }

      // Draw nodes
      ctx.fillStyle = nodeColor;
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    function loop() {
      if (!document.hidden) {
        drawFrame(true);
      }
      rafId = requestAnimationFrame(loop);
    }

    resize();
    window.addEventListener("resize", () => {
      resize();
      if (reduceMotion) drawFrame(false);
    });

    if (reduceMotion) {
      drawFrame(false);
    } else {
      loop();
    }

    window.addEventListener("beforeunload", () => {
      if (rafId) cancelAnimationFrame(rafId);
    });
  });
})();
