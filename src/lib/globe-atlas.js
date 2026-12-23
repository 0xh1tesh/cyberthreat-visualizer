import { geoEquirectangular, geoPath } from 'd3-geo';
import { CanvasTexture } from 'three';

// A single map texture keeps borders out of the per-frame mesh and raycast lists.
// Reuse projected paths for picking, theme changes and historical highlights.
const WIDTH = 2048;
const HEIGHT = WIDTH / 2;
const project = geoEquirectangular().translate([WIDTH / 2, HEIGHT / 2]).scale(WIDTH / (2 * Math.PI));
const path = geoPath(project);

export function createAtlas(countries) {
  const canvas = document.createElement('canvas');
  canvas.width = WIDTH;
  canvas.height = HEIGHT;
  const context = canvas.getContext('2d');
  const regions = countries.map(country => ({
    name: country.properties.name,
    shape: new Path2D(path(country)),
    bounds: path.bounds(country),
  }));
  const texture = new CanvasTexture(canvas);

  function paint(colors, affected, fallback) {
    context.clearRect(0, 0, WIDTH, HEIGHT);
    if (fallback) {
      context.fillStyle = colors.sea;
      context.fillRect(0, 0, WIDTH, HEIGHT);
    }
    context.strokeStyle = fallback ? colors.coast : 'rgba(213,235,255,0.21)';
    context.lineWidth = 1;
    for (const { name, shape } of regions) {
      const highlight = affected.has(name.toLowerCase());
      if (highlight || fallback) {
        context.fillStyle = highlight ? 'rgba(202,152,99,0.46)' : colors.land;
        context.fill(shape);
      }
      context.stroke(shape);
    }
    texture.needsUpdate = true;
  }

  function pick({ lng, lat }) {
    const [x, y] = project([lng, lat]);
    return regions.find(({ bounds: [[left, top], [right, bottom]], shape }) =>
      x >= left && x <= right && y >= top && y <= bottom && context.isPointInPath(shape, x, y))?.name;
  }

  return { texture, paint, pick };
}
