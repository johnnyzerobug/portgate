/**
 * Built-in offline vector world landmass contours (Equirectangular 1000x500).
 * Zero external map tiles, zero third-party network requests.
 */

export const MAP_WIDTH = 1000;
export const MAP_HEIGHT = 500;

export interface ProjectedPoint {
  x: number;
  y: number;
}

export function projectLatLng(lat: number, lng: number): ProjectedPoint {
  const clampedLat = Math.max(-85, Math.min(85, lat));
  const clampedLng = Math.max(-180, Math.min(180, lng));
  const x = ((clampedLng + 180) / 360) * MAP_WIDTH;
  const y = ((90 - clampedLat) / 180) * MAP_HEIGHT;
  return { x, y };
}

/**
 * Generates a curved quadratic Bezier SVG path connecting a client node to the central gateway.
 */
export function createArcPath(from: ProjectedPoint, to: ProjectedPoint): string {
  const midX = (from.x + to.x) / 2;
  const midY = (from.y + to.y) / 2;
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const distance = Math.hypot(dx, dy);
  const lift = Math.min(90, Math.max(16, distance * 0.24));
  const ctrlY = Math.max(12, midY - lift);
  return `M ${from.x.toFixed(1)} ${from.y.toFixed(1)} Q ${midX.toFixed(1)} ${ctrlY.toFixed(1)} ${to.x.toFixed(1)} ${to.y.toFixed(1)}`;
}

export interface VectorRegion {
  id: string;
  name: string;
  d: string;
}

/**
 * Simplified natural-earth-style equirectangular polygons mapped to 1000x500:
 * x = (lng + 180) / 360 * 1000, y = (90 - lat) / 180 * 500.
 */
export const WORLD_LANDMASS_PATHS: readonly VectorRegion[] = [
  {
    id: 'north-america',
    name: 'North America',
    d: 'M 38 66 L 78 58 L 128 62 L 166 56 L 210 68 L 252 60 L 288 76 L 312 104 L 336 122 L 320 144 L 296 154 L 278 174 L 272 194 L 258 190 L 246 178 L 228 184 L 216 206 L 236 226 L 258 242 L 248 248 L 224 234 L 204 218 L 184 198 L 166 174 L 154 150 L 138 134 L 116 116 L 96 98 L 62 92 L 36 82 Z',
  },
  {
    id: 'greenland',
    name: 'Greenland',
    d: 'M 304 26 L 364 20 L 418 28 L 434 52 L 404 76 L 372 90 L 348 80 L 332 56 Z',
  },
  {
    id: 'caribbean',
    name: 'Caribbean',
    d: 'M 262 194 L 290 198 L 302 206 L 278 206 L 258 200 Z',
  },
  {
    id: 'south-america',
    name: 'South America',
    d: 'M 278 228 L 308 226 L 338 240 L 370 258 L 398 274 L 402 296 L 386 322 L 364 344 L 344 370 L 326 402 L 312 426 L 298 424 L 294 398 L 296 362 L 288 326 L 272 296 L 266 266 L 270 244 Z',
  },
  {
    id: 'uk-ireland',
    name: 'United Kingdom & Ireland',
    d: 'M 476 92 L 492 90 L 498 108 L 484 114 L 474 106 Z',
  },
  {
    id: 'iceland',
    name: 'Iceland',
    d: 'M 432 66 L 456 64 L 460 74 L 438 76 Z',
  },
  {
    id: 'scandinavia',
    name: 'Scandinavia',
    d: 'M 512 86 L 528 60 L 558 46 L 584 52 L 578 74 L 560 92 L 542 96 L 526 92 Z',
  },
  {
    id: 'europe',
    name: 'Continental Europe',
    d: 'M 472 138 L 486 122 L 512 110 L 538 102 L 572 96 L 602 106 L 608 128 L 586 144 L 566 154 L 548 150 L 536 164 L 526 152 L 510 144 L 488 152 L 472 148 Z',
  },
  {
    id: 'africa',
    name: 'Africa',
    d: 'M 468 164 L 504 156 L 546 166 L 588 168 L 604 190 L 634 218 L 642 238 L 618 264 L 610 296 L 594 328 L 576 356 L 552 362 L 536 334 L 526 298 L 522 266 L 494 252 L 464 246 L 448 224 L 452 192 Z',
  },
  {
    id: 'madagascar',
    name: 'Madagascar',
    d: 'M 624 298 L 636 294 L 638 328 L 626 334 L 620 318 Z',
  },
  {
    id: 'eurasia-asia',
    name: 'Asia & Eurasia',
    d: 'M 596 86 L 628 60 L 682 48 L 748 44 L 824 52 L 896 62 L 952 72 L 936 92 L 902 104 L 882 128 L 866 152 L 844 166 L 836 184 L 818 198 L 798 206 L 782 224 L 768 214 L 758 196 L 742 204 L 724 226 L 708 224 L 696 196 L 674 186 L 650 202 L 624 206 L 602 184 L 594 158 L 606 132 L 592 108 Z',
  },
  {
    id: 'japan',
    name: 'Japan',
    d: 'M 874 134 L 888 124 L 898 136 L 886 154 L 872 164 L 866 156 L 874 146 Z',
  },
  {
    id: 'taiwan-philippines',
    name: 'East & SE Asian Islands',
    d: 'M 834 182 L 840 182 L 838 194 L 832 192 Z M 836 202 L 850 208 L 854 228 L 842 232 L 834 218 Z',
  },
  {
    id: 'maritime-se-asia',
    name: 'Indonesia & Malaysia',
    d: 'M 772 240 L 798 254 L 824 260 L 858 264 L 874 268 L 850 274 L 810 270 L 778 260 L 764 248 Z M 812 242 L 832 238 L 838 252 L 818 254 Z',
  },
  {
    id: 'new-guinea',
    name: 'New Guinea',
    d: 'M 868 256 L 902 260 L 916 274 L 890 276 L 866 268 Z',
  },
  {
    id: 'australia',
    name: 'Australia',
    d: 'M 822 310 L 860 296 L 896 300 L 926 322 L 924 358 L 902 378 L 868 372 L 836 364 L 816 344 Z',
  },
  {
    id: 'new-zealand',
    name: 'New Zealand',
    d: 'M 956 368 L 970 362 L 974 382 L 958 398 L 948 394 L 958 378 Z',
  },
];

export const LATITUDE_GRATICULES = [-60, -30, 0, 30, 60];
export const LONGITUDE_GRATICULES = [-120, -60, 0, 60, 120];
