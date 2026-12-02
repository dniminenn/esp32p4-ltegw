# Third-party code in the firmware

Crates compiled into the image for the chip, pinned by exact version in each crate and by checksum in its `Cargo.lock`.
None was audited line by line; they are trusted on reputation and wide use. Several contain `unsafe` internally.

| Crate | Version | sha256 | Licence | Brought in by |
|---|---|---|---|---|
| aead | 0.6.1 | `1973cfbc1a2daf9cf550e74e1f088c28e7f7d8c1e1418fb6c9dc5184b7e84c99` | MIT OR Apache-2.0 | ltegw-wg |
| bitflags | 1.3.2 | `bef38d45163c2f1dde094a7dfd33ccf595c92905c8f8f4fdc18d06fb1037718a` | MIT/Apache-2.0 | ltegw-ip |
| blake2 | 0.11.0 | `5b5d4d889834ee8ecfc0f8426ad30faf7cdcb10f741a8e6d7224d95325479f6f` | MIT OR Apache-2.0 | ltegw-wg |
| block-buffer | 0.12.1 | `d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa` | MIT OR Apache-2.0 | ltegw-wg |
| byteorder | 1.5.1 | `34fb07aac3b9f547c7af8dc897dfe73c10847b6c71130c364bdd7891d979c816` | Unlicense OR MIT | ltegw-ip |
| cfg-if | 1.0.5 | `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600` | MIT OR Apache-2.0 | ltegw-wg, ltegw-ip |
| chacha20 | 0.10.2 | `65c35e4b699c7e15ccbe7ee35c005e4fc0a278d22238a2857e6ce2dadeda1b06` | MIT OR Apache-2.0 | ltegw-wg |
| chacha20poly1305 | 0.11.0 | `9b89e1c441e926b9c82a8d023f6e1b7ae0adcfaa7d621814e4d60789bac751cb` | Apache-2.0 OR MIT | ltegw-wg |
| cipher | 0.5.2 | `e8cf2a2c93cd704877c0858356ed03480ff301ee950b43f1cbe4573b088bfa6c` | MIT OR Apache-2.0 | ltegw-wg |
| cmov | 0.5.4 | `0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a` | Apache-2.0 OR MIT | ltegw-wg |
| crypto-common | 0.2.2 | `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` | MIT OR Apache-2.0 | ltegw-wg |
| ctutils | 0.4.8 | `261af4dc7a06ea8a527a8717d8cbba3417530d6ea14e1edb3de6b67806be474f` | Apache-2.0 OR MIT | ltegw-wg |
| curve25519-dalek | 5.1.0 | `94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f` | BSD-3-Clause | ltegw-wg |
| digest | 0.11.3 | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` | MIT OR Apache-2.0 | ltegw-wg |
| hash32 | 0.3.1 | `47d60b12902ba28e2730cd37e95b8c9223af2808df9e902d4df49588d1470606` | MIT OR Apache-2.0 | ltegw-ip |
| heapless | 0.9.4 | `411fdef4df93751117bd9ef8caa0e7f99c65dafec5bd84313eb8e2fdd75e32f2` | MIT OR Apache-2.0 | ltegw-ip |
| hybrid-array | 0.4.15 | `27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17` | MIT OR Apache-2.0 | ltegw-wg |
| inout | 0.2.6 | `3a580c13f0ffc335ef42dd3f6b1a41b726051c5e1656d9a3aa6fddb3c5dfbbf9` | MIT OR Apache-2.0 | ltegw-wg |
| managed | 0.8.0 | `0ca88d725a0a943b096803bd34e73a4437208b6077654cc4ecb2947a5f91618d` | 0BSD | ltegw-ip |
| poly1305 | 0.9.1 | `6e2d0073b297041425c7c3df6eb4792d598a15323fe63346852b092eca02904c` | Apache-2.0 OR MIT | ltegw-wg |
| rand_core | 0.10.1 | `63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69` | MIT OR Apache-2.0 | ltegw-wg |
| sha2 | 0.11.3 | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` | MIT OR Apache-2.0 | ltegw-sig |
| smoltcp | 0.14.0 | `b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f` | 0BSD | ltegw-ip |
| stable_deref_trait | 1.2.1 | `6ce2be8dc25455e1f91df71bfa12ad37d7af1092ae736f3a6cd0e37bc7810596` | MIT OR Apache-2.0 | ltegw-ip |
| subtle | 2.6.1 | `13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292` | BSD-3-Clause | ltegw-wg |
| typenum | 1.20.1 | `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20` | MIT OR Apache-2.0 | ltegw-wg |
| universal-hash | 0.6.1 | `f4987bdc12753382e0bec4a65c50738ffaabc998b9cdd1f952fb5f39b0048a96` | MIT OR Apache-2.0 | ltegw-wg |
| x25519-dalek | 3.0.0 | `e7e8131a03190127fb2263afc72b322ecadae46b6ff8c6f399ff5d02f5559af6` | BSD-3-Clause | ltegw-wg |
| zeroize | 1.9.2 | `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa` | Apache-2.0 OR MIT | ltegw-wg |
