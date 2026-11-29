import { gsap } from "gsap";
import {
  AdditiveBlending,
  AmbientLight,
  BufferAttribute,
  BufferGeometry,
  Group,
  IcosahedronGeometry,
  Mesh,
  MeshBasicMaterial,
  MeshPhysicalMaterial,
  OctahedronGeometry,
  PerspectiveCamera,
  PointLight,
  Points,
  PointsMaterial,
  Scene,
  SRGBColorSpace,
  TorusGeometry,
  WebGLRenderer,
} from "three";

export function mountSecurityCore(hero) {
  const canvas = hero.querySelector("canvas");
  if (!canvas) throw new Error("The security core canvas is missing.");

  const scene = new Scene();
  const camera = new PerspectiveCamera(36, 1, 0.1, 50);
  camera.position.set(0, 0, 8.6);

  const renderer = new WebGLRenderer({
    canvas,
    alpha: true,
    antialias: true,
    powerPreference: "low-power",
  });
  renderer.setPixelRatio(
    Math.min(window.devicePixelRatio || 1, window.innerWidth < 620 ? 1.25 : 1.5),
  );
  renderer.setClearColor(0x000000, 0);
  renderer.outputColorSpace = SRGBColorSpace;

  scene.add(new AmbientLight(0x7284ff, 1.6));
  const blueLight = new PointLight(0x36bfff, 34, 12);
  blueLight.position.set(-3.2, 2.4, 3.8);
  scene.add(blueLight);
  const violetLight = new PointLight(0x9656ff, 30, 12);
  violetLight.position.set(3.1, -2.2, 2.8);
  scene.add(violetLight);

  const core = new Group();
  scene.add(core);
  core.add(
    new Mesh(
      new IcosahedronGeometry(0.79, 2),
      new MeshPhysicalMaterial({
        color: 0x5652aa,
        emissive: 0x19215d,
        emissiveIntensity: 0.8,
        metalness: 0.76,
        roughness: 0.19,
        clearcoat: 0.8,
      }),
    ),
  );
  core.add(
    new Mesh(
      new IcosahedronGeometry(0.94, 1),
      new MeshBasicMaterial({
        color: 0x83aaff,
        wireframe: true,
        transparent: true,
        opacity: 0.38,
      }),
    ),
  );

  const ringMaterials = [
    new MeshBasicMaterial({
      color: 0x4abfff,
      transparent: true,
      opacity: 0.82,
      blending: AdditiveBlending,
    }),
    new MeshBasicMaterial({
      color: 0x9664ff,
      transparent: true,
      opacity: 0.75,
      blending: AdditiveBlending,
    }),
    new MeshBasicMaterial({
      color: 0x627eff,
      transparent: true,
      opacity: 0.56,
      blending: AdditiveBlending,
    }),
  ];
  const ringSettings = [
    { radius: 1.38, tube: 0.018, rotation: [0.34, 0.16, 0.08] },
    { radius: 1.75, tube: 0.012, rotation: [1.08, 0.1, 0.62] },
    { radius: 2.08, tube: 0.009, rotation: [0.84, 0.92, 0.16] },
  ];
  const rings = ringSettings.map((setting, index) => {
    const ring = new Mesh(
      new TorusGeometry(
        setting.radius,
        setting.tube,
        8,
        window.innerWidth < 620 ? 112 : 180,
      ),
      ringMaterials[index],
    );
    ring.rotation.set(...setting.rotation);
    scene.add(ring);
    return ring;
  });

  const particleCount = window.innerWidth < 620 ? 110 : 220;
  const particlePositions = new Float32Array(particleCount * 3);
  for (let index = 0; index < particleCount; index += 1) {
    const angle = Math.random() * Math.PI * 2;
    const height = Math.random() * 2 - 1;
    const radius = 2.25 + Math.random() * 1.05;
    const planarRadius = Math.sqrt(1 - height * height);
    particlePositions[index * 3] = Math.cos(angle) * planarRadius * radius;
    particlePositions[index * 3 + 1] = height * radius;
    particlePositions[index * 3 + 2] =
      Math.sin(angle) * planarRadius * radius * 0.34;
  }
  const particleGeometry = new BufferGeometry();
  particleGeometry.setAttribute(
    "position",
    new BufferAttribute(particlePositions, 3),
  );
  scene.add(
    new Points(
      particleGeometry,
      new PointsMaterial({
        color: 0x9bbdff,
        size: 0.025,
        transparent: true,
        opacity: 0.74,
        sizeAttenuation: true,
      }),
    ),
  );

  const satellites = new Group();
  for (const [x, y, z, size, color] of [
    [-2.14, 0.86, 0.2, 0.12, 0x65ceff],
    [2.28, 0.26, -0.3, 0.1, 0xb38bff],
    [0.88, -1.96, 0.12, 0.085, 0x8b83ff],
  ]) {
    const satellite = new Mesh(
      new OctahedronGeometry(size, 0),
      new MeshBasicMaterial({
        color,
        transparent: true,
        opacity: 0.88,
        wireframe: true,
      }),
    );
    satellite.position.set(x, y, z);
    satellites.add(satellite);
  }
  scene.add(satellites);

  const resize = () => {
    const { width, height } = hero.getBoundingClientRect();
    if (!width || !height) return;
    camera.aspect = width / height;
    camera.position.z = width < 520 ? 9.5 : 8.6;
    camera.updateProjectionMatrix();
    renderer.setSize(width, height, false);
    renderer.render(scene, camera);
  };
  window.addEventListener("resize", resize, { passive: true });
  resize();

  const timeline = gsap.timeline({ repeat: -1 });
  timeline
    .to(core.rotation, { y: Math.PI * 2, duration: 34, ease: "none" }, 0)
    .to(
      core.rotation,
      { x: 0.26, duration: 8, yoyo: true, repeat: 3, ease: "sine.inOut" },
      0,
    )
    .to(rings[0].rotation, { z: Math.PI * 2, duration: 48, ease: "none" }, 0)
    .to(
      rings[1].rotation,
      { y: rings[1].rotation.y + Math.PI * 2, duration: 58, ease: "none" },
      0,
    )
    .to(
      rings[2].rotation,
      { x: rings[2].rotation.x + Math.PI * 2, duration: 66, ease: "none" },
      0,
    )
    .to(
      satellites.rotation,
      { y: Math.PI * 2, duration: 72, ease: "none" },
      0,
    );

  let frameId = 0;
  let inView = false;
  const renderFrame = () => {
    frameId = 0;
    if (!inView || document.hidden) return;
    renderer.render(scene, camera);
    frameId = window.requestAnimationFrame(renderFrame);
  };
  const setActive = (active) => {
    inView = active;
    if (active && !document.hidden) {
      timeline.resume();
      if (!frameId) frameId = window.requestAnimationFrame(renderFrame);
    } else {
      timeline.pause();
      if (frameId) {
        window.cancelAnimationFrame(frameId);
        frameId = 0;
      }
    }
  };
  const visibilityObserver = new IntersectionObserver(([entry]) => {
    setActive(entry.isIntersecting);
  });
  visibilityObserver.observe(hero);
  document.addEventListener("visibilitychange", () => setActive(inView));
  hero.classList.add("has-webgl");
}
