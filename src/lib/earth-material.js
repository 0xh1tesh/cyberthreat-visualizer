import { ShaderMaterial, TextureLoader } from 'three';

// The light is fixed to the viewer to keep the terminator visible during exploration.
// The imagery is a composite, not a forecast or an astronomical clock.
const vertexShader = `
  varying vec2 tex;
  varying vec3 normalView;
  varying vec3 eye;
  void main() {
    tex = uv;
    normalView = normalMatrix * normal;
    vec4 p = modelViewMatrix * vec4(position, 1.);
    eye = -p.xyz;
    gl_Position = projectionMatrix * p;
  }`;

const fragmentShader = `
  varying vec2 tex;
  varying vec3 normalView;
  varying vec3 eye;
  uniform sampler2D daylight;
  uniform sampler2D night;
  uniform sampler2D clouds;
  uniform sampler2D boundaries;
  uniform float ready;
  uniform float hasAtlas;
  uniform float drift;
  void main() {
    vec3 n = normalize(normalView);
    vec3 v = normalize(eye);
    vec3 sun = normalize(vec3(-.83, .43, .28));
    float incidence = dot(n, sun);
    float lit = smoothstep(-.16, .30, incidence);
    float rim = 1. - max(0., dot(n, v));
    vec3 surface = texture2D(daylight, tex).rgb;
    vec3 dark = texture2D(night, tex).rgb;
    float ocean = smoothstep(.015, .12, surface.b - surface.r);
    vec2 cuv = vec2(fract(tex.x - drift), tex.y);
    float cloud = smoothstep(.07, .94, texture2D(clouds, cuv).r);
    float shadow = texture2D(clouds, cuv + vec2(-.0015, .001)).r;
    vec3 dayColor = surface * vec3(.96, .98, 1.) * (.55 + .58 * max(incidence, 0.));
    dayColor += ocean * vec3(.04, .075, .095);
    dayColor *= 1. - .38 * shadow;
    float glint = pow(max(0., dot(reflect(-sun, n), v)), 34.);
    dayColor += vec3(.6, .84, 1.) * glint * ocean * .22;
    float lights = smoothstep(.18, .86, dark.r);
    vec3 nightColor = vec3(.012, .03, .078) + surface * .18 + dark * .24
      + vec3(1., .71, .38) * lights * .76;
    vec3 color = mix(nightColor, dayColor, lit);
    color = mix(color, mix(vec3(.15, .21, .32), vec3(.82,.84,.85), lit), cloud * (.25 + lit * .50));
    color = mix(vec3(.035,.11,.19), color, ready);
    vec4 border = texture2D(boundaries, tex);
    color = mix(color, border.rgb, border.a * hasAtlas);
    // Compress highlights and keep the horizon inside the globe silhouette.
    float luminance = dot(color, vec3(.2126, .7152, .0722));
    color = mix(vec3(luminance), color, .62) * .88;
    color = mix(color, vec3(.44, .52, .58), pow(rim, 3.8) * .82);
    // Maps are sampled in display space. Convert once to the renderer's linear space.
    gl_FragColor = vec4(pow(max(color, vec3(0.)), vec3(2.2)), 1.);
    #include <colorspace_fragment>
  }`;

export function createEarth(onFailure) {
  const uniforms = {
    daylight: { value: null }, night: { value: null }, clouds: { value: null },
    boundaries: { value: null }, ready: { value: 0 }, hasAtlas: { value: 0 }, drift: { value: 0 },
  };
  const material = new ShaderMaterial({ vertexShader, fragmentShader, uniforms });
  let disposed = false;
  const loader = new TextureLoader();
  const maps = [['daylight', 'day'], ['night', 'night'], ['clouds', 'clouds']].map(([slot, name]) => {
    const texture = loader.load(`/textures/earth-${name}.jpg`, () => {
      if (disposed) return;
      if (slot === 'daylight') uniforms.ready.value = 1;
    }, undefined, () => { if (!disposed) onFailure(); });
    uniforms[slot].value = texture;
    return texture;
  });
  material.addEventListener('dispose', () => {
    disposed = true;
    maps.forEach(map => map.dispose());
  });
  return material;
}
