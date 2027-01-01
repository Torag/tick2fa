/**
 * Local 256-word list and unbiased generator for memorable master passphrases.
 */

export const MEMORABLE_WORDS = [
  'acorn', 'amber', 'anchor', 'angel', 'antler', 'apple', 'apricot', 'arctic',
  'armor', 'arrow', 'aspen', 'atlas', 'atom', 'aurora', 'autumn', 'avocado',
  'azalea', 'badger', 'bamboo', 'banjo', 'banner', 'banyan', 'barley', 'barrel',
  'basalt', 'beacon', 'beaver', 'belfry', 'berry', 'birch', 'bison', 'blaze',
  'blossom', 'bobcat', 'bonfire', 'boulder', 'breeze', 'bridge', 'bronze', 'brook',
  'buckeye', 'buffalo', 'cabin', 'cactus', 'cairn', 'calico', 'camera', 'camper',
  'candle', 'canopy', 'canyon', 'canvas', 'captain', 'caramel', 'carbon', 'caribou',
  'cascade', 'castle', 'cedar', 'cellar', 'chalice', 'chapel', 'cherry', 'chisel',
  'cider', 'cinder', 'cipher', 'citadel', 'citron', 'clover', 'cobalt', 'cobble',
  'coconut', 'comet', 'compass', 'condor', 'conifer', 'copper', 'coral', 'cornet',
  'cosmos', 'cougar', 'cradle', 'crater', 'creek', 'crescent', 'crimson', 'crocus',
  'crystal', 'cypress', 'dagger', 'dahlia', 'daisy', 'dawn', 'delta', 'desert',
  'diamond', 'dolphin', 'domino', 'dragon', 'drift', 'drizzle', 'druid', 'dune',
  'dynamo', 'eagle', 'eclipse', 'eddy', 'elder', 'emerald', 'ember', 'empire',
  'enamel', 'encore', 'engine', 'equinox', 'ermine', 'estate', 'ether', 'fable',
  'falcon', 'fathom', 'feather', 'fennel', 'fern', 'fiddle', 'fig', 'finches',
  'firefly', 'fjord', 'flannel', 'flicker', 'flint', 'flora', 'flute', 'forest',
  'forge', 'fossil', 'fountain', 'foxglove', 'fresco', 'frost', 'galaxy', 'galleon',
  'garden', 'garnet', 'gazelle', 'geyser', 'ginger', 'glacier', 'glade', 'glider',
  'glimmer', 'granite', 'gravel', 'griffin', 'grotto', 'grove', 'harbor', 'harvest',
  'haven', 'hazel', 'heather', 'hemlock', 'herald', 'heron', 'hickory', 'hilltop',
  'hollow', 'horizon', 'hornet', 'hunter', 'hyacinth', 'ibex', 'icicle', 'indigo',
  'inkwell', 'iris', 'ironwood', 'island', 'ivory', 'ivy', 'jackal', 'jade',
  'jaguar', 'jasmine', 'jasper', 'javelin', 'juniper', 'kestrel', 'kettle', 'keyhole',
  'keystone', 'kiln', 'kingdom', 'kodiak', 'lagoon', 'lantern', 'larch', 'larkspur',
  'laurel', 'lava', 'lavender', 'leather', 'ledge', 'lemon', 'leopard', 'lichen',
  'lilac', 'linden', 'linnet', 'lizard', 'lobster', 'locket', 'locust', 'lodge',
  'lotus', 'lumber', 'lunar', 'lynx', 'magma', 'magnet', 'magnolia', 'magpie',
  'mahogany', 'mallard', 'mammoth', 'mango', 'mantis', 'maple', 'marble', 'marigold',
  'marina', 'marmot', 'marshal', 'marten', 'meadow', 'melody', 'mercury', 'mesa',
  'meteor', 'mica', 'midday', 'millpond', 'mimosa', 'mineral', 'minnow', 'mint',
  'mirage', 'mitten', 'monarch', 'moose', 'morning', 'mosaic', 'moss', 'muffin',
];

/** Each word adds 8 bits. A copied vault can be guessed at without limit, so a master password gets 64 bits. */
export const PASSPHRASE_WORD_COUNT = 8;

/**
 * Generate a hyphen-separated memorable passphrase using unbiased CSPRNG sampling.
 * @returns {string}
 */
export function generatePassphrase() {
  const n = MEMORABLE_WORDS.length;
  const maxValid = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  const words = [];

  try {
    while (words.length < PASSPHRASE_WORD_COUNT) {
      crypto.getRandomValues(buf);
      if (buf[0] < maxValid) {
        words.push(MEMORABLE_WORDS[buf[0] % n]);
      }
    }
    return words.join('-');
  } finally {
    buf.fill(0);
  }
}
