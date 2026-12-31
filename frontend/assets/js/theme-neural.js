(function initThemeAndNeuralNet() {
  const THEME_KEY = "cybershield_theme_v3";

  // Keep only the two supported modes: Stark (default) and Doom
  function normalizeTheme(raw) {
    if (raw === "doom" || raw === "cyber" || raw === "light") return "doom";
    return "stark";
  }

  // Apply the selected theme and update the top-right toggle button
  function applyTheme(theme) {
    const mode = normalizeTheme(theme);
    document.documentElement.setAttribute("data-theme", mode);
    try {
      localStorage.setItem(THEME_KEY, mode);
    } catch {
      // Ignore storage errors in private mode
    }

    const themeBtn = document.getElementById("theme-toggle-btn");
    if (themeBtn) {
      // Show the current active mode name and icon in its own theme color
      const currentLabel = mode === "stark" ? "Stark" : "Doom";
      const aria = mode === "stark"
        ? "Current theme: Stark. Click to switch to Doom."
        : "Current theme: Doom. Click to switch to Stark.";
      themeBtn.setAttribute("aria-label", aria);
      themeBtn.setAttribute("title", aria);
      themeBtn.dataset.mode = mode;

      const labelEl = themeBtn.querySelector(".theme-label");
      if (labelEl) labelEl.textContent = currentLabel;

      const starkIcon = themeBtn.querySelector(".icon-stark");
      const doomIcon = themeBtn.querySelector(".icon-doom");
      if (starkIcon) starkIcon.style.display = mode === "stark" ? "block" : "none";
      if (doomIcon) doomIcon.style.display = mode === "doom" ? "block" : "none";
    }

    // Swap dual-mode Stark (J.A.R.V.I.S.) and Doom (Latveria) labels across the page
    document.querySelectorAll("[data-stark-text][data-doom-text]").forEach((node) => {
      node.textContent = mode === "stark" ? node.dataset.starkText : node.dataset.doomText;
    });
  }

  // Apply saved theme before DOM renders to prevent color flash
  let savedTheme = "stark";
  try {
    savedTheme = normalizeTheme(localStorage.getItem(THEME_KEY));
  } catch {
    savedTheme = "stark";
  }
  applyTheme(savedTheme);

  document.addEventListener("DOMContentLoaded", () => {
    applyTheme(document.documentElement.getAttribute("data-theme") || savedTheme);

    const themeBtn = document.getElementById("theme-toggle-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        const current = normalizeTheme(document.documentElement.getAttribute("data-theme"));
        applyTheme(current === "stark" ? "doom" : "stark");
      });
    }

    // Floating Arc Reactor radial navigation (shared across all 4 pages)
    const arcBtn = document.getElementById("arc-menu-btn");
    const navDock = document.getElementById("nav-capsule");
    if (arcBtn && navDock) {
      const navNodes = Array.from(navDock.querySelectorAll(".arc-node"));
      const tethers = Array.from(navDock.querySelectorAll(".arc-tether"));

      // Full-screen blur backdrop behind the open radial menu (outside transformed dock)
      const backdrop = document.createElement("div");
      backdrop.className = "arc-backdrop";
      backdrop.setAttribute("aria-hidden", "true");
      document.body.appendChild(backdrop);

      // Soft bottom fade so scrolled content stays clear of the floating Reactor
      const safeFade = document.createElement("div");
      safeFade.className = "arc-safe-fade";
      safeFade.setAttribute("aria-hidden", "true");
      document.body.appendChild(safeFade);

      function setArcOpen(open) {
        arcBtn.setAttribute("aria-expanded", String(open));
        navDock.classList.toggle("is-open", open);
        arcBtn.classList.toggle("is-open", open);
        backdrop.classList.toggle("is-open", open);
        if (!open) {
          tethers.forEach((tether) => tether.classList.remove("is-lit"));
        }
      }

      backdrop.addEventListener("click", () => setArcOpen(false));

      arcBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        const isOpen = arcBtn.getAttribute("aria-expanded") === "true";
        setArcOpen(!isOpen);
      });

      // Highlight the laser tether matching the hovered or focused nav link
      navNodes.forEach((navNode, nodeIndex) => {
        const lightUp = () => {
          navDock.classList.add("has-focus");
          tethers.forEach((tether, lineIndex) => {
            tether.classList.toggle("is-lit", lineIndex === nodeIndex);
          });
        };
        const dimDown = () => {
          navDock.classList.remove("has-focus");
          tethers.forEach((tether) => tether.classList.remove("is-lit"));
        };
        navNode.addEventListener("mouseenter", lightUp);
        navNode.addEventListener("mouseleave", dimDown);
        navNode.addEventListener("focus", lightUp);
        navNode.addEventListener("blur", dimDown);
      });

      document.addEventListener("click", (event) => {
        if (!navDock.contains(event.target)) {
          setArcOpen(false);
        }
      });

      document.addEventListener("keydown", (event) => {
        if (event.key === "Escape") {
          setArcOpen(false);
        } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
          event.preventDefault();
          const isOpen = arcBtn.getAttribute("aria-expanded") === "true";
          setArcOpen(!isOpen);
        }
      });

      window.addEventListener("pageshow", () => setArcOpen(false));
    }

    // Background neural network canvas
    const canvas = document.getElementById("neural-bg");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0;
    let height = 0;
    let nodes = [];
    let shapes = [];
    let pulses = [];
    let ripples = [];
    let frameId = null;

    // Track pointer position, dwell hold, and charge for gravity pull + blast scatter
    const pointer = {
      x: -9999,
      y: -9999,
      active: false,
      down: false,
      holdX: -9999,
      holdY: -9999,
      holdStart: 0,
      charge: 0,
    };

    // Scatter gathered nodes fast outward like a Repulsor / Arcane shockwave blast
    function blastWave(originX, originY, force = 10.5) {
      const blastRadius = 310;
      for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        const dx = node.x - originX;
        const dy = node.y - originY;
        const dist = Math.hypot(dx, dy);
        if (dist < blastRadius) {
          const strength = (1 - dist / blastRadius) * force + 2.2;
          const angle = dist > 1 ? Math.atan2(dy, dx) : Math.random() * Math.PI * 2;
          node.vx += Math.cos(angle) * strength;
          node.vy += Math.sin(angle) * strength;
          const maxBlast = 13.5;
          const totalSpeed = Math.hypot(node.vx, node.vy);
          if (totalSpeed > maxBlast) {
            node.vx = (node.vx / totalSpeed) * maxBlast;
            node.vy = (node.vy / totalSpeed) * maxBlast;
          }
          node.blast = 1;
        }
      }

      if (!reduceMotion && ripples.length < 8) {
        ripples.push({ x: originX, y: originY, r: 10, a: 0.78, speed: 8.4, fade: 0.026, lw: 2.3, secondary: false });
        ripples.push({ x: originX, y: originY, r: 4, a: 0.62, speed: 12.6, fade: 0.036, lw: 1.3, secondary: true });
      }
    }

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = width + "px";
      canvas.style.height = height + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // Scale node count with screen area
      const nodeCount = Math.max(38, Math.min(82, Math.floor((width * height) / 18000)));
      nodes = [];
      for (let i = 0; i < nodeCount; i++) {
        const roll = Math.random();
        const hue = roll < 0.44 ? "primary" : roll < 0.78 ? "secondary" : "tertiary";
        const isHub = Math.random() < 0.26;
        nodes.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.44,
          vy: (Math.random() - 0.5) * 0.44,
          r: isHub ? 2.5 + Math.random() * 1.4 : 1.4 + Math.random() * 1.1,
          hub: isHub,
          hue,
          phase: Math.random() * Math.PI * 2,
        });
      }

      // Drifting shield and hexagon outlines in the deep background
      const shapeCount = Math.max(5, Math.min(10, Math.floor(width / 180)));
      shapes = [];
      for (let i = 0; i < shapeCount; i++) {
        shapes.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.14,
          vy: -0.07 - Math.random() * 0.12,
          size: 16 + Math.random() * 18,
          angle: Math.random() * Math.PI * 2,
          spin: (Math.random() - 0.5) * 0.004,
          kind: i % 2 === 0 ? "shield" : "hex",
          hue: i % 2 === 0 ? "primary" : "secondary",
        });
      }
      pulses = [];
    }

    function getPalette(mode) {
      if (mode === "doom") {
        // Doom mode: deep emerald-teal mesh
        return {
          primary: "20, 241, 185",
          secondary: "20, 220, 210",
          tertiary: "90, 175, 160",
          wave1: "16, 208, 138",
          wave2: "20, 220, 210",
          edgeAlpha: 0.25,
          glowAlpha: 0.29,
        };
      }
      // Stark mode: velvet burgundy-red and warm champagne-rose gold grading
      return {
        primary: "201, 34, 75",
        secondary: "230, 194, 162",
        tertiary: "142, 34, 72",
        wave1: "142, 18, 52",
        wave2: "206, 148, 118",
        edgeAlpha: 0.24,
        glowAlpha: 0.34,
      };
    }

    function drawAmbientWaves(palette, timeMs) {
      const time = (timeMs || 0) * 0.00042;
      const waves = [
        { yFrac: 0.26, amp: 44, freq: 2.0, phase: time * 1.0, rgb: palette.wave1, alpha: 0.022 },
        { yFrac: 0.56, amp: 54, freq: 1.65, phase: -time * 0.78 + 1.4, rgb: palette.wave2, alpha: 0.02 },
        { yFrac: 0.82, amp: 36, freq: 2.35, phase: time * 0.62 + 3.1, rgb: palette.wave1, alpha: 0.017 },
      ];
      const segments = 36;
      const glowLayers = [
        { w: 200, mult: 0.42 },
        { w: 110, mult: 0.68 },
        { w: 50, mult: 0.92 },
        { w: 18, mult: 1.1 },
      ];

      for (let i = 0; i < waves.length; i++) {
        const wave = waves[i];
        ctx.save();
        ctx.lineCap = "round";
        ctx.lineJoin = "round";
        ctx.beginPath();
        for (let step = 0; step <= segments; step++) {
          const x = (width / segments) * step;
          const wavePos = (step / segments) * Math.PI * wave.freq;
          const y = height * wave.yFrac
            + Math.sin(wavePos + wave.phase) * wave.amp
            + Math.cos(wavePos * 0.6 - wave.phase * 0.7) * (wave.amp * 0.35);
          if (step === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }

        // Layered wide strokes create a feathered atmospheric ribbon
        for (let layerIndex = 0; layerIndex < glowLayers.length; layerIndex++) {
          const layer = glowLayers[layerIndex];
          ctx.strokeStyle = `rgba(${wave.rgb}, ${(wave.alpha * layer.mult).toFixed(4)})`;
          ctx.lineWidth = layer.w;
          ctx.stroke();
        }

        // Thin center line running through each wave
        ctx.strokeStyle = `rgba(${wave.rgb}, ${(wave.alpha * 3.0).toFixed(3)})`;
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.restore();
      }
    }

    function drawShield(x, y, size, color) {
      ctx.save();
      ctx.translate(x, y);
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.1;
      ctx.beginPath();
      ctx.moveTo(0, -size * 0.6);
      ctx.lineTo(size * 0.48, -size * 0.34);
      ctx.lineTo(size * 0.48, size * 0.08);
      ctx.quadraticCurveTo(size * 0.42, size * 0.46, 0, size * 0.66);
      ctx.quadraticCurveTo(-size * 0.42, size * 0.46, -size * 0.48, size * 0.08);
      ctx.lineTo(-size * 0.48, -size * 0.34);
      ctx.closePath();
      ctx.stroke();

      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(0, 0, 1.6, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }

    function drawHex(x, y, size, angle, color) {
      ctx.save();
      ctx.translate(x, y);
      ctx.rotate(angle);
      ctx.strokeStyle = color;
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let side = 0; side < 6; side++) {
        const corner = (Math.PI / 3) * side;
        const px = Math.cos(corner) * size * 0.55;
        const py = Math.sin(corner) * size * 0.55;
        if (side === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.stroke();
      ctx.restore();
    }

    function spawnPulse(nodeA, nodeB, hue) {
      if (pulses.length >= 16) return;
      pulses.push({
        ax: nodeA.x,
        ay: nodeA.y,
        bx: nodeB.x,
        by: nodeB.y,
        t: 0,
        speed: 0.0048 + Math.random() * 0.005,
        hue,
      });
    }

    function drawFrame(animate, timeMs) {
      const mode = normalizeTheme(document.documentElement.getAttribute("data-theme"));
      const palette = getPalette(mode);
      const maxDist = Math.min(198, Math.max(132, width * 0.142));
      const gravityRange = 200;

      ctx.clearRect(0, 0, width, height);

      // Slow ambient wave ribbons behind the mesh
      drawAmbientWaves(palette, timeMs);

      // Drifting shield and hexagon outlines
      for (let i = 0; i < shapes.length; i++) {
        const shape = shapes[i];
        if (animate) {
          shape.x += shape.vx;
          shape.y += shape.vy;
          shape.angle += shape.spin;
          if (shape.y < -40) {
            shape.y = height + 40;
            shape.x = Math.random() * width;
          }
          if (shape.x < -40) shape.x = width + 40;
          if (shape.x > width + 40) shape.x = -40;
        }
        const shapeColor = `rgba(${palette[shape.hue]}, 0.12)`;
        if (shape.kind === "shield") drawShield(shape.x, shape.y, shape.size, shapeColor);
        else drawHex(shape.x, shape.y, shape.size, shape.angle, shapeColor);
      }

      // Move nodes with soft pull toward the cursor (stronger when held in one place)
      if (animate) {
        if (pointer.active) {
          const heldMs = performance.now() - pointer.holdStart;
          const targetCharge = pointer.down ? 1 : heldMs > 300 ? Math.min(1, (heldMs - 300) / 900) : 0;
          pointer.charge += (targetCharge - pointer.charge) * 0.08;
        } else {
          pointer.charge = 0;
        }

        const pullStrength = 0.035 + pointer.charge * 0.085;
        const activeRange = gravityRange + pointer.charge * 65;

        for (let i = 0; i < nodes.length; i++) {
          const node = nodes[i];
          if (pointer.active && !node.blast) {
            const dx = pointer.x - node.x;
            const dy = pointer.y - node.y;
            const dist = Math.hypot(dx, dy);
            if (dist > 22 && dist < activeRange) {
              const pull = (1 - dist / activeRange) * pullStrength;
              node.vx += (dx / dist) * pull;
              node.vy += (dy / dist) * pull;
            }
          }

          const speed = Math.hypot(node.vx, node.vy);
          if (node.blast) {
            // Smoothly coast down fast blast scatter back into calm drift
            node.vx *= 0.935;
            node.vy *= 0.935;
            if (speed < 1.15) {
              node.blast = 0;
            }
          } else if (speed > 1.05 + pointer.charge * 1.4) {
            node.vx *= 0.96;
            node.vy *= 0.96;
          }

          node.x += node.vx;
          node.y += node.vy;
          if (node.x < 0 || node.x > width) {
            node.vx *= -1;
            node.x = Math.max(0, Math.min(width, node.x));
          }
          if (node.y < 0 || node.y > height) {
            node.vy *= -1;
            node.y = Math.max(0, Math.min(height, node.y));
          }
        }
      }

      // Connecting lines between nearby nodes
      for (let i = 0; i < nodes.length; i++) {
        const nodeA = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const nodeB = nodes[j];
          const dist = Math.hypot(nodeA.x - nodeB.x, nodeA.y - nodeB.y);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * palette.edgeAlpha;
            const rgb = palette[nodeA.hue];
            ctx.strokeStyle = `rgba(${rgb}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = nodeA.hub || nodeB.hub ? 1.45 : 1.05;
            ctx.beginPath();
            ctx.moveTo(nodeA.x, nodeA.y);
            ctx.lineTo(nodeB.x, nodeB.y);
            ctx.stroke();

            if (animate && Math.random() < 0.003) {
              spawnPulse(nodeA, nodeB, nodeA.hue);
            }
          }
        }

        // Faint tether lines linking nearby nodes to the cursor
        if (pointer.active) {
          const cursorDist = Math.hypot(pointer.x - nodeA.x, pointer.y - nodeA.y);
          if (cursorDist < gravityRange) {
            const alpha = (1 - cursorDist / gravityRange) * 0.24;
            ctx.strokeStyle = `rgba(${palette[nodeA.hue]}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1.15;
            ctx.beginPath();
            ctx.moveTo(nodeA.x, nodeA.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.stroke();
          }
        }
      }

      // Soft glow around the active cursor
      if (pointer.active) {
        const cursorGlow = ctx.createRadialGradient(pointer.x, pointer.y, 0, pointer.x, pointer.y, 88);
        cursorGlow.addColorStop(0, `rgba(${palette.primary}, 0.1)`);
        cursorGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
        ctx.fillStyle = cursorGlow;
        ctx.beginPath();
        ctx.arc(pointer.x, pointer.y, 88, 0, Math.PI * 2);
        ctx.fill();
      }

      // Smooth tapered light pulses traveling along edges
      if (animate) {
        const nextPulses = [];
        for (let i = 0; i < pulses.length; i++) {
          const pulse = pulses[i];
          pulse.t += pulse.speed;
          if (pulse.t < 1.08) {
            const clampedHead = Math.min(1, pulse.t);
            const easedHead = 0.5 - 0.5 * Math.cos(clampedHead * Math.PI);
            const tailRaw = Math.max(0, clampedHead - 0.36);
            const easedTail = 0.5 - 0.5 * Math.cos(tailRaw * Math.PI);

            const headX = pulse.ax + (pulse.bx - pulse.ax) * easedHead;
            const headY = pulse.ay + (pulse.by - pulse.ay) * easedHead;
            const tailX = pulse.ax + (pulse.bx - pulse.ax) * easedTail;
            const tailY = pulse.ay + (pulse.by - pulse.ay) * easedTail;
            const fade = pulse.t > 0.85
              ? Math.max(0, (1.08 - pulse.t) / 0.23)
              : Math.min(1, pulse.t / 0.14);
            const rgb = palette[pulse.hue];

            if (Math.hypot(headX - tailX, headY - tailY) > 2) {
              const outerGlow = ctx.createLinearGradient(tailX, tailY, headX, headY);
              outerGlow.addColorStop(0, `rgba(${rgb}, 0)`);
              outerGlow.addColorStop(0.65, `rgba(${rgb}, ${0.18 * fade})`);
              outerGlow.addColorStop(1, `rgba(${rgb}, ${0.42 * fade})`);
              ctx.save();
              ctx.lineCap = "round";
              ctx.strokeStyle = outerGlow;
              ctx.lineWidth = 4.2;
              ctx.beginPath();
              ctx.moveTo(tailX, tailY);
              ctx.lineTo(headX, headY);
              ctx.stroke();

              const coreGlow = ctx.createLinearGradient(tailX, tailY, headX, headY);
              coreGlow.addColorStop(0, `rgba(${rgb}, 0)`);
              coreGlow.addColorStop(0.55, `rgba(${rgb}, ${0.42 * fade})`);
              coreGlow.addColorStop(1, `rgba(${rgb}, ${0.88 * fade})`);
              ctx.strokeStyle = coreGlow;
              ctx.lineWidth = 1.6;
              ctx.beginPath();
              ctx.moveTo(tailX, tailY);
              ctx.lineTo(headX, headY);
              ctx.stroke();
              ctx.restore();
            }

            const halo = ctx.createRadialGradient(headX, headY, 0, headX, headY, 8.5);
            halo.addColorStop(0, `rgba(${rgb}, ${0.68 * fade})`);
            halo.addColorStop(0.45, `rgba(${rgb}, ${0.24 * fade})`);
            halo.addColorStop(1, `rgba(${rgb}, 0)`);
            ctx.fillStyle = halo;
            ctx.beginPath();
            ctx.arc(headX, headY, 8.5, 0, Math.PI * 2);
            ctx.fill();

            nextPulses.push(pulse);
          }
        }
        pulses = nextPulses;
      }

      // Shockwave blast and click ripples
      if (animate && ripples.length) {
        const nextRipples = [];
        for (let i = 0; i < ripples.length; i++) {
          const ripple = ripples[i];
          ripple.r += ripple.speed || 2.8;
          ripple.a -= ripple.fade || 0.018;
          if (ripple.a > 0) {
            const color = ripple.secondary ? palette.secondary : palette.primary;
            ctx.strokeStyle = `rgba(${color}, ${ripple.a.toFixed(3)})`;
            ctx.lineWidth = ripple.lw || 1.4;
            ctx.beginPath();
            ctx.arc(ripple.x, ripple.y, ripple.r, 0, Math.PI * 2);
            ctx.stroke();
            nextRipples.push(ripple);
          }
        }
        ripples = nextRipples;
      }

      // Nodes with soft glowing halos
      for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        const rgb = palette[node.hue];
        const pulseScale = node.hub ? 0.86 + 0.14 * Math.sin(timeMs * 0.0022 + node.phase) : 1;
        const glowRadius = node.hub ? node.r * 4.6 * pulseScale : node.r * 2.8;

        const halo = ctx.createRadialGradient(node.x, node.y, 0, node.x, node.y, glowRadius);
        halo.addColorStop(0, `rgba(${rgb}, ${(palette.glowAlpha * pulseScale).toFixed(3)})`);
        halo.addColorStop(1, `rgba(${rgb}, 0)`);
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(node.x, node.y, glowRadius, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = `rgba(${rgb}, 0.7)`;
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    let running = false;

    function loop(timeMs) {
      if (!running) return;
      if (!document.hidden) {
        drawFrame(true, timeMs || 0);
      }
      frameId = requestAnimationFrame(loop);
    }

    function startLoop() {
      if (reduceMotion) {
        drawFrame(false, 0);
        return;
      }
      if (!running) {
        running = true;
        frameId = requestAnimationFrame(loop);
      }
    }

    function stopLoop() {
      running = false;
      if (frameId !== null) {
        cancelAnimationFrame(frameId);
        frameId = null;
      }
    }

    window.addEventListener("pointermove", (event) => {
      const now = performance.now();
      const movedFromHold = Math.hypot(event.clientX - pointer.holdX, event.clientY - pointer.holdY);

      // Fire a fast scatter blast when moving away from a charged dwell spot
      if (pointer.active && !pointer.down && pointer.charge > 0.35 && movedFromHold > 38) {
        blastWave(pointer.holdX, pointer.holdY, 6 + pointer.charge * 8.5);
        pointer.holdX = event.clientX;
        pointer.holdY = event.clientY;
        pointer.holdStart = now;
        pointer.charge = 0;
      } else if (!pointer.active || movedFromHold > 22) {
        pointer.holdX = event.clientX;
        pointer.holdY = event.clientY;
        pointer.holdStart = now;
      }

      pointer.x = event.clientX;
      pointer.y = event.clientY;
      pointer.active = true;
    }, { passive: true });

    window.addEventListener("pointerleave", () => {
      if (pointer.active && pointer.charge > 0.25) {
        blastWave(pointer.x, pointer.y, 6 + pointer.charge * 8);
      }
      pointer.active = false;
      pointer.down = false;
      pointer.charge = 0;
    }, { passive: true });

    window.addEventListener("pointerdown", (event) => {
      pointer.x = event.clientX;
      pointer.y = event.clientY;
      pointer.holdX = event.clientX;
      pointer.holdY = event.clientY;
      pointer.holdStart = performance.now();
      pointer.active = true;
      pointer.down = true;
    }, { passive: true });

    window.addEventListener("pointerup", (event) => {
      if (pointer.down) {
        blastWave(event.clientX, event.clientY, 8.5 + pointer.charge * 6.5);
      }
      pointer.down = false;
      pointer.charge = 0;
      pointer.holdStart = performance.now();
    }, { passive: true });

    resize();
    window.addEventListener("resize", () => {
      resize();
      if (reduceMotion) drawFrame(false, 0);
    });

    startLoop();

    // Restart animation and sync theme when returning via browser Back/Forward cache
    window.addEventListener("pageshow", () => {
      try {
        applyTheme(localStorage.getItem(THEME_KEY));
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

    // Subtle 1-second energy sweep across the top edge when a page loads
    if (!reduceMotion && !document.querySelector(".hud-boot-beam")) {
      const beam = document.createElement("div");
      beam.className = "hud-boot-beam";
      beam.setAttribute("aria-hidden", "true");
      document.body.appendChild(beam);
      window.setTimeout(() => beam.remove(), 1200);
    }

    // Gentle 3D hologram tilt + moving spotlight on module and team cards (desktop only)
    const canTilt = !reduceMotion && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    if (canTilt) {
      document.querySelectorAll(".cyber-panel, .member-card").forEach((card) => {
        card.addEventListener("pointermove", (event) => {
          const rect = card.getBoundingClientRect();
          const relX = (event.clientX - rect.left) / rect.width;
          const relY = (event.clientY - rect.top) / rect.height;
          const tiltY = (relX - 0.5) * 6;
          const tiltX = (0.5 - relY) * 6;
          card.style.setProperty("--mx", (relX * 100).toFixed(1) + "%");
          card.style.setProperty("--my", (relY * 100).toFixed(1) + "%");
          card.style.transform = `perspective(900px) rotateX(${tiltX.toFixed(2)}deg) rotateY(${tiltY.toFixed(2)}deg) translateY(-3px)`;
        });
        card.addEventListener("pointerleave", () => {
          card.style.transform = "";
        });
      });
    }

    // Scroll-reveal entrance for lower Home sections
    const revealItems = Array.from(document.querySelectorAll(".reveal-on-scroll, .step-card"));
    if (revealItems.length) {
      if (reduceMotion || !("IntersectionObserver" in window)) {
        revealItems.forEach((item) => item.classList.add("is-visible"));
      } else {
        const observer = new IntersectionObserver((entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add("is-visible");
              observer.unobserve(entry.target);
            }
          });
        }, { threshold: 0.14 });
        revealItems.forEach((item) => observer.observe(item));
      }
    }

    // Easter egg: Ctrl+Shift+M or clicking the status chip fires a Reactor overcharge pulse
    function triggerOvercharge() {
      const reactor = document.getElementById("arc-menu-btn");
      if (reactor) {
        reactor.classList.remove("is-overcharged");
        void reactor.offsetWidth;
        reactor.classList.add("is-overcharged");
        window.setTimeout(() => reactor.classList.remove("is-overcharged"), 950);
      }
      if (!reduceMotion) {
        blastWave(width / 2, height - 66, 13.5);
      }
    }

    document.querySelectorAll(".protocol-readout").forEach((chip) => {
      chip.title = "Click for Reactor overcharge pulse (Ctrl+Shift+M)";
      chip.addEventListener("click", triggerOvercharge);
    });

    document.addEventListener("keydown", (event) => {
      if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === "m") {
        event.preventDefault();
        triggerOvercharge();
      }
    });
  });
})();
