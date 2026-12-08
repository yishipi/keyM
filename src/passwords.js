import { randomInt } from 'node:crypto';

/** 生成高熵密码（支持随机字符或易记随机词短语）。 */
export function generatePassword({ mode = 'random', length = 24, symbols = true, words = 10 } = {}) {
  if (mode === 'passphrase') {
    const count = Math.min(Math.max(Math.trunc(Number(words)) || 10, 4), 10);
    const chosen = [];
    for (let i = 0; i < count; i++) {
      chosen.push(WORDLIST[randomInt(0, WORDLIST.length)]);
    }
    chosen.push(String(randomInt(10, 99)));
    return chosen.join('-');
  }
  const size = Math.min(Math.max(Math.trunc(Number(length)) || 24, 12), 128);
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const sym = '!@#$%^&*()-_=+[]{}:?';
  const pools = symbols ? [lower, upper, digits, sym] : [lower, upper, digits];
  const all = pools.join('');
  const chars = pools.map(pool => pool[randomInt(0, pool.length)]);
  while (chars.length < size) chars.push(all[randomInt(0, all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

const WORDLIST = [
  'amber', 'anchor', 'apple', 'arctic', 'aspen', 'atlas', 'autumn', 'azure',
  'bamboo', 'beacon', 'berry', 'birch', 'breeze', 'bridge', 'bronze', 'brook',
  'canyon', 'cedar', 'cinder', 'citrus', 'cloud', 'cobalt', 'comet', 'copper',
  'coral', 'crane', 'creek', 'crest', 'crystal', 'cypress', 'dawn', 'delta',
  'drift', 'dune', 'echo', 'ember', 'falcon', 'fern', 'fjord', 'flame',
  'flint', 'forest', 'frost', 'galaxy', 'garden', 'glacier', 'granite', 'grove',
  'harbor', 'hazel', 'horizon', 'indigo', 'island', 'ivory', 'jade', 'jasper',
  'jungle', 'kelp', 'kestrel', 'lagoon', 'lantern', 'laurel', 'lemon', 'linen',
  'lotus', 'lunar', 'mango', 'maple', 'marble', 'meadow', 'meteor', 'mint',
  'mist', 'monarch', 'moss', 'nebula', 'nectar', 'nickel', 'north', 'oak',
  'oasis', 'ocean', 'olive', 'onyx', 'opal', 'orbit', 'orchid', 'osprey',
  'otter', 'palm', 'pebble', 'pepper', 'petal', 'phoenix', 'pine', 'planet',
  'plume', 'polar', 'poplar', 'prairie', 'prism', 'quartz', 'quiver', 'rain',
  'raven', 'reef', 'ridge', 'river', 'robin', 'saffron', 'sage', 'salmon',
  'sand', 'sapphire', 'sequoia', 'shadow', 'shell', 'sierra', 'silver', 'slate',
  'solar', 'sparrow', 'spice', 'spruce', 'star', 'stone', 'storm', 'summit',
  'sunset', 'swift', 'terra', 'thistle', 'thunder', 'tide', 'tiger', 'timber',
  'topaz', 'trail', 'tulip', 'tundra', 'umber', 'valley', 'velvet', 'verbena',
  'violet', 'voyage', 'walnut', 'wave', 'willow', 'wind', 'winter', 'zephyr'
];

