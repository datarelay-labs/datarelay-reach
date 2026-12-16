# Reach — license 2.0 Rust dependency review evidence

**Review evidence only. Not a product license, a final release SBOM, or legal clearance.**

Scope: baseline `99652a691cd972929cf55308dc9290c267d852e9`, `poc/rust-core/Cargo.lock`. Registry entries include development and target-specific dependencies and may include multiple versions of one crate. The actual shipped target and feature graph must be resolved before release.

- Lock SHA-256: `a45b29dcd1d893a4649200dc5d61e6dedacee2b6967598233dbf827975825223`
- Full archive/notice receipt SHA-256: `ab26b1868cc6a3b26712cdc78624fc9ccff1bd486c6066ed4a6460988cecf44e`
- Method: downloaded exact crates.io archives from static.crates.io, compared SHA-256 against the committed Cargo.lock, read packaged Cargo.toml and legal filenames without extracting or executing code. Recorded original license expressions, not normalized or inferred rights.
- Archive checksum matches: 145/145. Declared expressions: 145/145. Identified license/notice files: 144/145.
- Exception: r-efi 6.0.0 declares MIT OR Apache-2.0 OR LGPL-2.1-or-later but no LICENSE/COPYING/NOTICE/COPYRIGHT file was found anywhere in the verified archive. Resolve upstream license text, chosen alternative, attribution and whether it is distributed in the actual target. Do not treat an optional LGPL alternative as compulsory or choose a license without review.
- Legacy syntax MIT/Apache-2.0 and multi-license AND/OR expressions must retain their actual upstream interpretation. Review Unicode data, LLVM exception, copyright/notice requirements and bundled native/browser artifacts before publishing.

## Declared expression counts

| License expression | Lock entries |
| --- | ---: |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 2 |
| Apache-2.0 | 3 |
| Apache-2.0 OR MIT | 11 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1 |
| MIT | 27 |
| MIT AND BSD-3-Clause | 1 |
| MIT OR Apache-2.0 | 75 |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later | 1 |
| MIT/Apache-2.0 | 1 |
| Unicode-3.0 | 18 |
| Unlicense OR MIT | 4 |
| Zlib OR Apache-2.0 OR MIT | 1 |

## Exact archive inventory

| Crate | Version | Declared license | Identified legal files | Archive SHA-256 (equals lock) |
| --- | --- | --- | --- | --- |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `82f6aeea286b8eb4dd3431a1be1b59d290ace00f5bfd8e2a159bc2a05e2c1667` |
| atomic-waker | 1.1.2 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT, LICENSE-THIRD-PARTY | `1505bd5d3d116872e7271a6d4e16d81d0c8570876c8de68093a09ac269d8aac0` |
| axum | 0.8.9 | MIT | LICENSE | `31b698c5f9a010f6573133b09e0de5408834d0c82f8d7475a89fc1867a71cd90` |
| axum-core | 0.5.6 | MIT | LICENSE | `08c78f31d7b1291f7ee735c1c6780ccde7785daae9a9206026862dab7d8792d1` |
| base64 | 0.23.1 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5` |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06` |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71` |
| block-buffer | 0.12.1 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa` |
| bumpalo | 3.20.4 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `87a0cf66fd1eb2fb7b822cb78370d82303750809bc6ba855f3f58e517d3238db` |
| bytes | 1.12.2 | MIT | LICENSE | `776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c` |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600` |
| chacha20 | 0.10.2 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `65c35e4b699c7e15ccbe7ee35c005e4fc0a278d22238a2857e6ce2dadeda1b06` |
| const-oid | 0.10.3 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `be95d4a884358a21a199689323c29e9256b4a1b315e22f183d155422041d3a9a` |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280` |
| cpufeatures | 0.3.1 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566` |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a` |
| crypto-common | 0.2.2 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` |
| digest | 0.10.7 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292` |
| digest | 0.11.3 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `c6232dd377dcc64799954cbd3a9bb882e9cdc1308ccd87b1c098f1fb2eaf82a8` |
| dyn-clone | 1.0.20 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `d0881ea181b1df73ff77ffaaf9c7544ecc11e82fba9b5f27b262a3c73a332555` |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `00d174d5400e5e8fd687ad1049e2f578285fa914201b1af7e8b112a4546bd826` |
| form_urlencoded | 1.2.3 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `afa489199eaffb1211795df1c6236ce1ad0d41a6fa45250add73e3b02420f06e` |
| futures | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `9a31d2a3fbaaeb2af2368bbdd904aa8e812d3c04a1ee10d3171f52d556e5d0a3` |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `b1f9e3d69d39e4862ffed03ed071a76f9a13ba1d9109d355b0f0aa6b15e393c4` |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `92d699e522242e69e3003b94ecc1f960f3a5e015aa7c5d7486e65ad01dd94f5e` |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `031b47cf1a3c6cc8bc2fc76cd437f521619387907d469316e7c0bc278f1f5432` |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `53c0fa8157de1303bfffdaa1cc2a673bfffb60102f76b0ef4441659124373fed` |
| futures-macro | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `9fb9654ba8355388abeb8dcb4fc62f511300867002afc858860463bdd9fe0c44` |
| futures-sink | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `1944426bf7d03f1d14f708785e4b33efd750b36d48a157b836b3efc15ede8e1d` |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `cd417de3d1d015fc3bfd2b1ea46dfc7bab72ef86f1cc7cc9c78e728b34a6d1fd` |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `0d50a92467f8ba5dd6e3ee5d4bd04d73ab2e4e1c44474a0674821dfce14b79bc` |
| generic-array | 0.14.7 | MIT | LICENSE | `85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a` |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099` |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `735eaa21a6a5ffb2e84362faaeb90c05ba8e19797ca30428478cb6ea3a4921bc` |
| http | 1.5.0 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `918d3568bebf352712bc2ef3d46a8bcf1a75b373be6539de198e9105cbbf9ce0` |
| http-body | 1.1.0 | MIT | LICENSE | `ca2a8f2913ee65f60facd6a5905613afaa448497a0230cc41ce022d93290bc2c` |
| http-body-util | 0.1.5 | MIT | LICENSE | `23169fe34a5fbcdd3f3862e78fb9b6fccd5f02a6dc6f732547005d45631ce71c` |
| httparse | 1.10.1 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87` |
| httpdate | 1.0.3 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `df3b46402a9d5adb4c86a0cf463f42e19994e3ee891101b1841f30a545cb49a9` |
| hybrid-array | 0.4.15 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17` |
| hyper | 1.13.0 | MIT | LICENSE | `229c6ff5584df4c6becbfe00567128bac768c8cd32ebc8a8366bd81ed072e8f3` |
| hyper-util | 0.1.21 | MIT | LICENSE | `ddc03d96684f9226b8a787cdb71488417b53ab5ea8fdb1dac946cb9431cc8bff` |
| icu_collections | 2.4.0 | Unicode-3.0 | LICENSE | `fe090a42a0d3140fed8c63263ed1fecc02422cb2f4bfe55cd8de2de1b8e105dd` |
| icu_locale_core | 2.4.0 | Unicode-3.0 | LICENSE | `25d29b57c17c6528d0dc4c2141cfa2d08200465acb537a3909c8b9b8a4a984c0` |
| icu_normalizer | 2.4.0 | Unicode-3.0 | LICENSE | `404a3b8c486f205c87fe7f23ab6894d84a4ad76d6e4671ae1981ba7def87c599` |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 | LICENSE | `20f0088bfb7441f7a37fa0c9e20cb1e9cba1cac6b9ce8cd2a6dc44294f8e8cbc` |
| icu_properties | 2.4.0 | Unicode-3.0 | LICENSE | `2ea83d991c56158f7cf898bf86436c1dfe7c07ee82fe88951f2695c9f37a379f` |
| icu_properties_data | 2.4.0 | Unicode-3.0 | LICENSE | `b98f29af82d02b163fe50161388350e743bb3107cc8e8c2f7314cb505faddfcf` |
| icu_provider | 2.4.0 | Unicode-3.0 | LICENSE | `413099315636c588ee8f011190b329b971a09a8fae9d157e01dcae8379468514` |
| idna | 1.1.0 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `3b0875f23caa03898994f6ddc501886a45c7d3d62d04d2d90788d47be1b1e4de` |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `cb68373c0d6620ef8105e855e7745e18b0d00d3bdb07fb532e434244cdb9a714` |
| indexmap | 2.14.2 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `cc4e190f5d26ca7051642629da2c52fc03bde85a03197c99408dcd291734c855` |
| ipnet | 2.12.2 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `791930b43c0d5973160d90a8f3894509f2b273430f5c5c73b668636d0287c5c0` |
| itoa | 1.0.19 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4` |
| jiff | 1.0.3 | Unlicense OR MIT | COPYING, LICENSE-MIT, UNLICENSE | `107f2e89536b6818514025f6787b0d94d819e54fe3b40365275fc753de485b3f` |
| jiff-core | 1.0.2 | Unlicense OR MIT | COPYING, LICENSE-MIT, UNLICENSE | `d44c923edf2bf456a982253f1a9ee1f6e89e421dffd0065d9b9a581da0def58f` |
| jiff-static | 1.0.3 | Unlicense OR MIT | COPYING, LICENSE-MIT, UNLICENSE | `4996f71e569e3a3e32b925c28ef8f0027dc30bb1d594b33eeda409eea185f5c8` |
| js-sys | 0.3.107 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `8dc09d2154098bbf4ef54eab6b117a3c24cbbffe94046b16ee6d6d4510584d3a` |
| libc | 0.2.191 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` |
| litemap | 0.8.3 | Unicode-3.0 | LICENSE | `47d9d19d1d6efa0109d2f65ff4c85cddd50bd572e5a00127ab10987290bcefae` |
| log | 0.4.35 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `5d15f86d12da44cd8d4ec3c73984537eb7f4cadcb9776a575a0a8a05ca11005c` |
| matchit | 0.8.4 | MIT AND BSD-3-Clause | LICENSE, LICENSE.httprouter | `47e1ffaa40ddd1f3ed91f717a33c8c0ee23fff369e3aa8772b9605cc1d22f4c3` |
| memchr | 2.8.3 | Unlicense OR MIT | COPYING, LICENSE-MIT, UNLICENSE | `cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98` |
| mime | 0.3.18 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `d5848f5a9e8117cf94f2f90faac24a87ff81600ff8628c1e3deaab572e76bfa1` |
| mio | 1.2.5 | MIT | LICENSE | `20521a903f02b0a573cd6840e9d0a5a0cc043d361fe924092cd70f8556cc9c4a` |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50` |
| pastey | 0.2.3 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `2ee67f1008b1ba2321834326597b8e186293b049a023cdef258527550b9935b4` |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `9b4f627cb1b25917193a259e49bdad08f671f8d9708acfd5fe0a8c1455d87220` |
| pin-project-lite | 0.2.18 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `c938015719552d665fd0553b90d96cd7ff58e83e4c061ca99e6bb78865a72752` |
| portable-atomic | 1.15.0 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `05c8b63e8d9609db387f0324918f81d68fe27748f084ef092fb35954d0539a85` |
| portable-atomic-util | 0.2.8 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `10ab3eb7f3becc3a1cbc4f2c6f20267996cfc1a6467a873763411b136a122715` |
| potential_utf | 0.1.6 | Unicode-3.0 | LICENSE | `d83eb9bc6d8e5cf568e7a1101d60ee05e81ed50ea106026f3d18deeb046d7661` |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9` |
| quote | 1.0.47 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001` |
| r-efi | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | Not found | `f8dcc9c7d52a811697d2151c701e0d08956f92b0e24136cf4cf27b57a6a0d9bf` |
| rand | 0.10.4 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `8f6fa277c67e6ea590466f04c3fe82cb509f0864fe470643e5570de9514a9b11` |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69` |
| ref-cast | 1.0.27 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `7e440fb4e4b4147295338efb76001ab9e4efc0e5839df2c47fc5ac2381d365c3` |
| ref-cast-impl | 1.0.27 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `92ecd8964f8453721699a1ed72037b0db49ce2f5a5138486ee89bed6f67cdf3a` |
| reqwest | 0.13.5 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `16a1cfa75cc186dd73d5818e510e042e40927bccc9c236b061cea97e1eb08029` |
| rmcp | 3.12.0 | Apache-2.0 | LICENSE | `fc4fa9a7558c480e1817c0f02e9a73782001ac1f47fb9d26cc073915963282ea` |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `cf54715a573b99ac80df0bc206da022bcd442c974952c7b9720069370852e21f` |
| schemars | 1.2.3 | MIT | LICENSE | `ab508826f74a77ca9d5aba6ff19b522583ee3eaf28a19384ff3d0e5835fadf6e` |
| schemars_derive | 1.2.3 | MIT | LICENSE | `e1c3a92094fa7d61aa124645844facb6b554dfc797136d0f5fd1f890e2bffc69` |
| serde | 1.0.229 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba` |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48` |
| serde_derive | 1.0.229 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348` |
| serde_derive_internals | 0.30.0 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `f852137cce035d6a4df67ccce505ff6b3e9fd3a10e3e52b24dc71e650bb1a9bd` |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6` |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283` |
| sha2 | 0.11.2 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `5b0e5c7d67bc53f435386b2130fdc900488c5703770f6d8a4633060e34288a27` |
| slab | 0.4.12 | MIT | LICENSE | `0c790de23124f9ab44544d7ac05d60440adc586479ce501c1d6d7da3cd8c9cf5` |
| smallvec | 1.16.6 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `3244542535d5de959d90ec55d1b5ff0fd2bb7b1310223907d5f11932847f7b59` |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `c3d1e2c7f27f8d4cb10542a02c49005dbd6e93095799d6f3be745fae9f8fedd4` |
| sse-stream | 0.2.6 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `c25ac7aff0abd1dbc474536e40416e1102c7dd9bfba0b9861c6d357f835dcfb4` |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `6ce2be8dc25455e1f91df71bfa12ad37d7af1092ae736f3a6cd0e37bc7810596` |
| syn | 2.0.119 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297` |
| syn | 3.0.10 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79` |
| sync_wrapper | 1.0.2 | Apache-2.0 | LICENSE | `0bf256ce5efdfa370213c1dabab5935a12e49f2c58d15e9eac2870d3b4f27263` |
| synstructure | 0.14.0 | MIT | LICENSE | `901704edd0dfe137f1987838ee4f259e4e063c31371bdb423f7ae38ec6f77f02` |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `09e52cb86a36cede5cb101bf8908837b3e4c6e5e59fe7fd85c23fb56200d189e` |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `fe5197923287db20a58125f0bc85c062f7f2c892de97b18c356f9efb14b28524` |
| tinystr | 0.8.5 | Unicode-3.0 | LICENSE | `abc840c238154d58f9e86b2792261edfde565a17696e1cda1a449de27979801a` |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT | LICENSE-APACHE.md, LICENSE-MIT.md, LICENSE-ZLIB.md | `fd3ca314f692efd6c868f8408f53fe444634a845f96c028b97d35f6a1f79f0ee` |
| tokio | 1.54.1 | MIT | LICENSE | `b52fd3255258d26fac7264ab5a76b53c13367136dc011d3d6ad4f8ed070396a3` |
| tokio-macros | 2.7.2 | MIT | LICENSE | `78773a2a397f451582ce068015985c33193cf6dea8b74d2a639fe457b2f07b0e` |
| tokio-stream | 0.1.19 | MIT | LICENSE | `a3d06f0b082ba57c26b79407372e57cf2a1e28124f78e9479fe80322cf53420b` |
| tokio-util | 0.7.20 | MIT | LICENSE | `e464cf451ba96ebfc6f9b6542f17ee8b8956e33f1e40d9690624e59d7a7f8a4b` |
| tower | 0.5.3 | MIT | LICENSE | `ebe5ef63511595f1344e2d5cfa636d973292adc0eec1f0ad45fae9f0851ab1d4` |
| tower-http | 0.6.11 | MIT | LICENSE | `4cfcf7e2740e6fc6d4d688b4ef00650406bb94adf4731e43c096c3a19fe40840` |
| tower-layer | 0.3.3 | MIT | LICENSE | `121c2a6cda46980bb0fcd1647ffaf6cd3fc79a013de288782836f6df9c48780e` |
| tower-service | 0.3.3 | MIT | LICENSE | `8df9b6e13f2d32c91b9bd719c00d1958837bc7dec474d94952798cc8e69eeec3` |
| tracing | 0.1.44 | MIT | LICENSE | `63e71662fa4b2a2c3a26f570f037eb95bb1f85397f3cd8076caed2f026a6d100` |
| tracing-attributes | 0.1.31 | MIT | LICENSE | `7490cfa5ec963746568740651ac6781f701c9c5ea257c58e057f3ba8cf69e8da` |
| tracing-core | 0.1.36 | MIT | LICENSE | `db97caf9d906fbde555dd62fa95ddba9eecfd14cb388e4f491a66d74cd5fb79a` |
| try-lock | 0.2.5 | MIT | LICENSE | `e421abadd41a4225275504ea4d6566923418b7f05506fbc9c0fe86ba7396114b` |
| typenum | 1.20.1 | MIT OR Apache-2.0 | LICENSE, LICENSE-APACHE, LICENSE-MIT | `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20` |
| unicode-general-category | 1.1.0 | Apache-2.0 | LICENSE | `0b993bddc193ae5bd0d623b49ec06ac3e9312875fdae725a975c51db1cc1677f` |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | LICENSE-APACHE, LICENSE-MIT, LICENSE-UNICODE | `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563` |
| unicode-normalization | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | LICENSE-APACHE, LICENSE-MIT, LICENSE-UNICODE | `75cd3fb03d5288b3ba9a1ee103ac7e9cbb59f0b03d64f8ddfcc04dd42758a85d` |
| url | 2.5.9 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `f00cd2407bb42c0ef17be88d4cf020f5cceffd121665bac9b8b9493a369b3b1a` |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `af3bd9d3e571c26fcce9d033b87ea5ab061b8d2ffe9b7a5675d810d68f03edf0` |
| utf_types | 1.0.0 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `3a3b425286980a367278453f3b6d28cdcb134b574e5a35824a6ff5eebad50bb6` |
| uuid | 1.29.3 | Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-MIT | `3c14b15dffa2f4bd712103e857140aa04a4f2ff6e955c77d7eb8e53ee02a3b64` |
| version_check | 0.9.5 | MIT/Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a` |
| want | 0.3.2 | MIT | LICENSE | `ec4cdd0dd910afe868b7ef477227d8d538b46b3075031afee8a9f2acb0a2ed0b` |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | LICENSE-APACHE, LICENSE-Apache-2.0_WITH_LLVM-exception, LICENSE-MIT | `ccf3ec651a847eb01de73ccad15eb7d99f80485de043efb2f370cd654f4ea44b` |
| wasm-bindgen | 0.2.130 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `a0181c14ddd6c7b8b0b0132a5f1ea2f32be0d893cd3ea97b6e3b28886b8a3d1c` |
| wasm-bindgen-futures | 0.4.80 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `5e14e0327cb5368ad60ccb22d04a9827a693c95a926d8d125e9fa39e0baec501` |
| wasm-bindgen-macro | 0.2.130 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `6e931a02a39abdbf66966fc35902b5ed58344750a70885bed4ebb3d8eaf28ed9` |
| wasm-bindgen-macro-support | 0.2.130 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `2ca4b54280e455bd831e33a6b8e734baf432fe63fbc35c42ac14ce67a043a53a` |
| wasm-bindgen-shared | 0.2.130 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `3b1f9c3798725016c6ee5f2f57869ec0831e8bbc0ab0310a86e787e97f41389e` |
| web-sys | 0.3.107 | MIT OR Apache-2.0 | LICENSE-APACHE, LICENSE-MIT | `d7d179596ff5ec0f6de4db64d54011bde6289cc49603d3a6e4ce3f329207ab88` |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | license-apache-2.0, license-mit | `f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5` |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | license-apache-2.0, license-mit | `ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc` |
| writeable | 0.6.4 | Unicode-3.0 | LICENSE | `3ad82d2a33cdc9674dc7465672f271e096168fcdbe0f799d9e6db8c5892679dc` |
| yoke | 0.8.4 | Unicode-3.0 | LICENSE | `417ef3fcf6c300b7dbd25c85531a746931c02ad536f3cf4786ed1e88223340b3` |
| yoke-derive | 0.8.4 | Unicode-3.0 | LICENSE | `ec8ebde2db3681e8c9980cc27822030e68752690ddfa9473e739aeb4dbde6d71` |
| zerofrom | 0.1.8 | Unicode-3.0 | LICENSE | `0ec05a11813ea801ff6d75110ad09cd0824ddba17dfe17128ea0d5f68e6c5272` |
| zerofrom-derive | 0.1.8 | Unicode-3.0 | LICENSE | `f75b4683f6c7f45248d4d64056a24298c6281e0993356d7d1b4a1a962ef10d4a` |
| zerotrie | 0.2.5 | Unicode-3.0 | LICENSE | `4ea269c3bd32f0a32c321907a2ae912ba6f4649bb0fc764a15627e99a7095a3f` |
| zerovec | 0.11.9 | Unicode-3.0 | LICENSE | `f58a2799cfe9a1670c7ea8edbd52ef8edb93cb37a7f83bf31ba9e35d9dae6a40` |
| zerovec-derive | 0.11.7 | Unicode-3.0 | LICENSE | `c3743ddbf47738d929cd1ae2e199d40d0162979dfe31aef8ae646d2bf00bf97a` |
| zmij | 1.0.23 | MIT | LICENSE-MIT | `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` |

## Qualification remaining

Resolve actual shipped feature/target dependency graph and license alternatives; collect applicable original texts and copyright notices; verify Node/browser binary, Rust/native and bundled assets against the exact release; preserve third-party grants and prior product versions. This inventory does not authorize publication.
