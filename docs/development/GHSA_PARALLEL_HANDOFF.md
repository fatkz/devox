# GHSA parallel curation — paused checkpoint

Observed at 2026-10-29T20:40:08.997953+00:00. Paused at the user's request; resume only on a new user instruction. The entire eligible GHSA queue is not yet complete.

The initial checkpoint reconciled exactly: 19,512 committed GHSA documents, 17,674 pending, eight prior-curated unchanged, zero open GHSA reservations and 2,439 commits.

Current GHSA: 19,928 committed, 17,234 pending, 24 reserved documents in 3 open reservations, and eight prior-curated unchanged.

Session commits: 52; cards: 416; semantic extractions: 333; dispositions: {'insufficient': 89, 'semantic': 320, 'metadata': 7}. Import-eligible documents/extractions: 320/333; manifests: 52. Exclusions: {'documentsWithoutImporterEntry': 96, 'semanticDocumentsWithoutImporterEntry': 0, 'semanticExtractionsExcluded': 0}.

Only committed output appears in delta.json. It awaits final full-state validation and later authorized integration; nothing has been imported into the running Stage-2 database.

Explicit native agent launches selected gpt-6.1-sol with max reasoning. The producer provider label is openai-codex; launch evidence is not separate provider attestation. This runtime supports four concurrent agents, below the requested maximum of 32. Parent alone performs producer mutations; agents write only designated originals/reviews. Each author holds at most one eight-document reservation; originals and exact corrections are retained.

Protected-file comparison: 2688 files checked; changed paths: []. Legacy WSTG rows unchanged: True; WSTG counts: {'pending': 132, 'reserved': 8}. Completed WSTG was not reprocessed.

Local Stage-2 database baseline SHA-256: 3c311be6015ed9c1c63a91c20979aff341a833b10ac5d7b436a8cd02ea16385f. Historical logical digest 9efc91f42ee94ac921f7e42d241d927cffe95b65f2bcaf6fc9166052572bef23 is carried checkpoint evidence, not a fresh VM comparison. No H1 work, harness code, SSH environment or global OMP settings were changed by this session.

Preliminary full pipeline.py validate passed before new commits: baseline-validation.json and baseline-validation.stdout.json preserve exit code 0 and real output. This is not final completion evidence. Final success still requires full validation after all mutations, zero pending GHSA, zero open GHSA reservations, and no uncommitted session work.

Latest full-state integrity checkpoint passed with exit code 0 at 2026-10-29T19:43:13.784130+00:00: 2462 producer commits, including 23 session packets. Receipt: `research/corpus/expansion-20261026/semantic/state/v1/drafts/ParallelGhsa/checkpoint-validation-00023.json` (SHA-256 `fb39339819c168db838e423d86868672db65bff5cc6f46903151ed9daa661b69`); actual stdout: `research/corpus/expansion-20261026/semantic/state/v1/drafts/ParallelGhsa/checkpoint-validation-00023.stdout.json` (SHA-256 `90fde420a0da1dad529e727ab26952a28cf9422587976cd50a81c3588701343f`). Later commits and the remaining queue still require terminal full validation.

## Current reservations

- ParallelGhsa_20261029_A2: `res_0247e5031d6c55dc33a60be4789a444549188c931a22633c2089633f47442a64` (8 documents).
- ParallelGhsa_20261029_C2: `res_4decf50092a99c0d8a74d51988c9be43e8300bc158791be2fb28ff2929826596` (8 documents).
- ParallelGhsa_20261029_B2: `res_e048b1e230cbc7ba96e7454924eee167953006dd0f38e6c6c99b5ba51cef2503` (8 documents).

## New committed delta

- `commit_04f4a45e707161ac00fca6127ab6eeddc7651488c54718623d58d6a2b327859b`; session-owned: True; receipt SHA-256 `dab788e83667a0079fb54941fa4031e6b84b5b787a3e1b1ec68fb4d4260621a5`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_04f4a45e707161ac00fca6127ab6eeddc7651488c54718623d58d6a2b327859b/corpus-import-001.json` — SHA-256 `a7a0ae1e41e2e360edba0eb00d3e3157ed96cf984c304d2483ae90642da8fc1b`.
- `commit_0813f84eb1da2828a59dc67f35a30e827ac65a47eac2f7e7f583b011033ca6c8`; session-owned: True; receipt SHA-256 `a1eb4a7df8051a0516f4f9d4ec6a118d431dc0bcd29a6a5179dc8a62fcf2ac82`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_0813f84eb1da2828a59dc67f35a30e827ac65a47eac2f7e7f583b011033ca6c8/corpus-import-001.json` — SHA-256 `0e4c96f5f321cdb5a065584268cbf67b5631ef5ee718b4ac540bf57ed2100153`.
- `commit_0fd2d25327111ba6a7cc7cbf77c5edfd0934b84fa3a91344dd8c8790bd4446fc`; session-owned: True; receipt SHA-256 `c06c5632180af76d1b4cd687bf59e22336c1033916cf873daadaa19689ba760e`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_0fd2d25327111ba6a7cc7cbf77c5edfd0934b84fa3a91344dd8c8790bd4446fc/corpus-import-001.json` — SHA-256 `970209ffc5070caeb45ea616891cb2fc7aaee8d17b8dbf5288b8b6c3ebfc2df9`.
- `commit_144310cf0c1ad838677d212905caa6e4142b6ab2daea86ee75f1b2b7c40aa69f`; session-owned: True; receipt SHA-256 `0ed8182245d9a20917f5a069466d1b5f61586da40e390173004e60da2dc5b6f3`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_144310cf0c1ad838677d212905caa6e4142b6ab2daea86ee75f1b2b7c40aa69f/corpus-import-001.json` — SHA-256 `6a1fe1cf38dfee20062f3c23a40ee9f854af380cd9caf5915b25870f3ce27164`.
- `commit_162a175e0ef439e6b154d6bd43a8209bacac631709e55c4e17ca91962fbd7f62`; session-owned: True; receipt SHA-256 `d9169b2237475c55393449e29e406dd7bc85fad2c5efa6016a0b8290f25a961c`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_162a175e0ef439e6b154d6bd43a8209bacac631709e55c4e17ca91962fbd7f62/corpus-import-001.json` — SHA-256 `c2d46f28fb061e617b829e6f3eeaf6335e486e39f2c740126cdbf820a7a169de`.
- `commit_18cb789ea6102cf1721dd698db097fe5e040bc1eccd42ffda0edb51bb6c4c676`; session-owned: True; receipt SHA-256 `73fba0a4c82fefa87b36d73d9dec01ed30d8e1ceaa42010cad1019ed2aa28b96`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_18cb789ea6102cf1721dd698db097fe5e040bc1eccd42ffda0edb51bb6c4c676/corpus-import-001.json` — SHA-256 `f617e92f3e08fc44cc67f8d57b41f63fbd59a19a7213ab0193073dbd4c8cad93`.
- `commit_1f131b226a12c1665b5363a2c78edcaca91ef053b851b5e13569b615b6f6d660`; session-owned: True; receipt SHA-256 `8dc8bf2af80794a427b390bfadbdf7896cc661a69c672175e4011b42102b33db`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_1f131b226a12c1665b5363a2c78edcaca91ef053b851b5e13569b615b6f6d660/corpus-import-001.json` — SHA-256 `a11639e4ddc272c83be393570f2267561681123efbccc9a8d690497fff069a8e`.
- `commit_23f033f5e4096d7a30b209566a88ac19d078b54a364728cf914e3e106e7c0eaa`; session-owned: True; receipt SHA-256 `68bab4e9777504679612ec71458c454264dacd0cf4fd6f15b6311fb1fd064ae8`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_23f033f5e4096d7a30b209566a88ac19d078b54a364728cf914e3e106e7c0eaa/corpus-import-001.json` — SHA-256 `53a3732b5ac445e24f94386a697bb72fb63d1cf86274d79b08da814519e7fe21`.
- `commit_23f2916347f31f238540f58837f9435b7dfeedc830848ddd03d51f8261761993`; session-owned: True; receipt SHA-256 `afec69e97156628184f0144b6523cf2576fa6dfc3c68fc3787987a679c7f3cd5`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_23f2916347f31f238540f58837f9435b7dfeedc830848ddd03d51f8261761993/corpus-import-001.json` — SHA-256 `995d343d875d04838f8d71e98baa387876e20428b35aae5ba882f53e7c1c06a9`.
- `commit_2919b797f3e6b238a8172db3befea925dc7dd8ca696330a5b71ffcef7c7059aa`; session-owned: True; receipt SHA-256 `a5227735112d1760fb6246057fe22b449c017836f46f1b9836c57823fa3ff5f9`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_2919b797f3e6b238a8172db3befea925dc7dd8ca696330a5b71ffcef7c7059aa/corpus-import-001.json` — SHA-256 `1c1afee3e1ea4131be5bd4c1cd5e08c46fed55f992044a375ae2f717c2b9ba41`.
- `commit_2d9ace60b667648d79b3d4f8a286bee2f36722c168449f81ef1022134e6af0fc`; session-owned: True; receipt SHA-256 `1d68581fd4d8ab0a8bacc7bcfc7b1a7fa0f07750bfb0b45f478a7e65a5491bab`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_2d9ace60b667648d79b3d4f8a286bee2f36722c168449f81ef1022134e6af0fc/corpus-import-001.json` — SHA-256 `a8cfe57554a21acb5d8c7a4dee8c6687cdb2d0fa5d6237e1f7f780c30092c420`.
- `commit_393612c64b8389f1fed685b9f6b0142e50dd5d42d19c772bfe1a2746b933c1cd`; session-owned: True; receipt SHA-256 `ec9a89127bd8c776d36ea641ac69eb43834fc5e76f45efb04c5414f800af4f96`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_393612c64b8389f1fed685b9f6b0142e50dd5d42d19c772bfe1a2746b933c1cd/corpus-import-001.json` — SHA-256 `8f8fff797f6f5326c048e5525ac50230584dcc385c9999eabcf8efa21bed7c5b`.
- `commit_3c4259a0525f87df2512feb642671587bd2f884a88688f06685e76ced4ac4f5d`; session-owned: True; receipt SHA-256 `96b5de67bc7c1855487402f2cbba05a2218e21e1d1a911654be992be72b2c0fc`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_3c4259a0525f87df2512feb642671587bd2f884a88688f06685e76ced4ac4f5d/corpus-import-001.json` — SHA-256 `cc0d85bf395eccabe4718107ce7dc4b484b954c3ca59c4719d3baadb15f056de`.
- `commit_408c89dfda26b1c0bab2fdf8e3dbe048fe1259e677dd63486013d550e22cdf60`; session-owned: True; receipt SHA-256 `c726a91b80fe8ddab35343b5902e1dbe3ffdd4e41fba64b2ae70810654c235fa`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_408c89dfda26b1c0bab2fdf8e3dbe048fe1259e677dd63486013d550e22cdf60/corpus-import-001.json` — SHA-256 `5a51cc9193f16c81050def2f61a8f10d2fa8a5602e37dbe5bff4b9edac379589`.
- `commit_4452f2e3c915bae65878d74c3e88762383ad64d25359323eb27a15fae91d8842`; session-owned: True; receipt SHA-256 `45a7d65bee769b5a5168eeb283fdf0d920c911cfb946566a26cae81d4b1215ea`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_4452f2e3c915bae65878d74c3e88762383ad64d25359323eb27a15fae91d8842/corpus-import-001.json` — SHA-256 `c0e17ed9691db9f8c6fc7e1ad95255d9654885cad8cf21d8a2c95d0a6c5a1c19`.
- `commit_44c65b6a9c9f41345bc7dcbdf6fedfc83994c4b086ab5b962288fa1283a97e07`; session-owned: True; receipt SHA-256 `e938f543cc79ab6c44b07878ef8502152c8ed8ce7d14a0bed715f79fad29dfa5`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_44c65b6a9c9f41345bc7dcbdf6fedfc83994c4b086ab5b962288fa1283a97e07/corpus-import-001.json` — SHA-256 `98dec256fb3f6dea8b6431cf8828246e7962e1066e6dda9a2e535efd698f6409`.
- `commit_4dfab0a01dd89baf324298a1a78a5449f2515c431ed9db8ccaff26fc5e4ffdbb`; session-owned: True; receipt SHA-256 `d5f2d7d7d3ae39c754c62a4174b2225585820acd9a7ee67f771d4125b10dce2a`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_4dfab0a01dd89baf324298a1a78a5449f2515c431ed9db8ccaff26fc5e4ffdbb/corpus-import-001.json` — SHA-256 `93b2a49589be7e06675a6fa1cb3309099b5ea95c8f0305e38aba58d15d4a4b92`.
- `commit_54fda648171eb0ada7ce4714e56574d7218e859fde721c6f2c549d86b2da8df7`; session-owned: True; receipt SHA-256 `90decf7f049fd69829a9f5dc881b33b759ece992a811ae9890b585820e52f7a6`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_54fda648171eb0ada7ce4714e56574d7218e859fde721c6f2c549d86b2da8df7/corpus-import-001.json` — SHA-256 `7cceac840282689d32c41432b670c724d4c7529a5150b87fd91f0ddb1c999157`.
- `commit_5588c422f5300282128a6951775ccacc9e7856241a659b8ca24fffb33d4c3a88`; session-owned: True; receipt SHA-256 `a631eaa96fcf25982adb19bf10ad0e61aaa1933f9c9f3748cc856f9429c70d1d`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_5588c422f5300282128a6951775ccacc9e7856241a659b8ca24fffb33d4c3a88/corpus-import-001.json` — SHA-256 `b4bfc2372972bea7364214d3dac4b99b1ebc1d3293a47be9aa2e5d82f288593f`.
- `commit_55b3ef95e298dc1b2b482cc55950fc2eaa2cca86d92dfac933d035e40e491d61`; session-owned: True; receipt SHA-256 `e6a8a4a42a9f2761bd86a660a7ca4b28d62a31bd5be2903ea9c58fa52df33bda`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_55b3ef95e298dc1b2b482cc55950fc2eaa2cca86d92dfac933d035e40e491d61/corpus-import-001.json` — SHA-256 `6bfdd1d4ad9b1b05ac379fd7b98d172e976d335463c508f53411aa18ad8d571b`.
- `commit_56d89d77631f3da7768062873681aca56ead7b840213a12555004019121bd688`; session-owned: True; receipt SHA-256 `5f0458a54eefc080386b916c946946987cd27347dcd5b6cf6f66b5b528918925`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_56d89d77631f3da7768062873681aca56ead7b840213a12555004019121bd688/corpus-import-001.json` — SHA-256 `5717da580cd451b1fbbc24bd1df6fe1f960cee8866408920c3a847413f0da540`.
- `commit_570495c9db94444bd668125a9a632a88d237e357ae0ccb8a15b2ad882b64fd9a`; session-owned: True; receipt SHA-256 `45a9f6ff2a0774b0195cdf5899d4fd3d9b55f3e9cdf2896def0724b71bb9b4d8`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_570495c9db94444bd668125a9a632a88d237e357ae0ccb8a15b2ad882b64fd9a/corpus-import-001.json` — SHA-256 `3453718031fb90f8755ec780d2fc683dc9d563842711c752e16431a115bcd065`.
- `commit_6390a870af6c62c5356ebace80001be612e32a4306439e0da232ffec1ab74288`; session-owned: True; receipt SHA-256 `6da74b23833432aa57f747a0a5bcba661a43308321ac98e05c2048d520bdc063`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_6390a870af6c62c5356ebace80001be612e32a4306439e0da232ffec1ab74288/corpus-import-001.json` — SHA-256 `90fa71b785cbb5041f109910a2e906bbdc44cf09d668cd69bd6573a7c7bdbed1`.
- `commit_68e937992acd7f340c6069098eeb18e0374c362d1a5ca27fcba000fb83a5c18c`; session-owned: True; receipt SHA-256 `b7e0f0c3ad656e96af0d589e2352cec16371cdf115ae58806b80d62964fa2725`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_68e937992acd7f340c6069098eeb18e0374c362d1a5ca27fcba000fb83a5c18c/corpus-import-001.json` — SHA-256 `469815d96e2a428703d3dd602a1095dc29e052c5d14ca28e6cf8d53ebf1012eb`.
- `commit_77d04703eb0104a28a3ed19bff9bbcf92ffcfac1f284a8858102760306bb5283`; session-owned: True; receipt SHA-256 `17b319b016ebbded82863b9169cd75df97e351af673ecdd7e68f7e2fb23929cb`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_77d04703eb0104a28a3ed19bff9bbcf92ffcfac1f284a8858102760306bb5283/corpus-import-001.json` — SHA-256 `b78cf330812aa09cb79e84de1139950553e8a1d9972fa7fd689e1b933225eac8`.
- `commit_8a93451e26362a254250ec662d67789f92dd8177ca069c209a51924477277788`; session-owned: True; receipt SHA-256 `5de7698845aa64cb8d8d7860aaa0c7158b0c52ea788226544123d2af7a259c21`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_8a93451e26362a254250ec662d67789f92dd8177ca069c209a51924477277788/corpus-import-001.json` — SHA-256 `a722eb8b9edcca0ea18ce4096850552a3b399d8db0ee0ed47fac3b4822901ae2`.
- `commit_8ce108e198af76f2948dba5829c193c6b2998d25a8a2c90b971d6bfed4874349`; session-owned: True; receipt SHA-256 `319eb65860bb7abead65f9eee6569d33c787fe811c20e2d09d8675aef5925474`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_8ce108e198af76f2948dba5829c193c6b2998d25a8a2c90b971d6bfed4874349/corpus-import-001.json` — SHA-256 `1145cb6d2047ea514fbd8c2a5609eb57f6adedbe47da44204ad450010966e51f`.
- `commit_947119ddb0a44fc62b69be71afea3044b0e5799446132667b4e41ffc028901f6`; session-owned: True; receipt SHA-256 `bd9347c5b09992644921b88b645699a92b0e22e9a38ebfa6f3a478ce5ae23043`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_947119ddb0a44fc62b69be71afea3044b0e5799446132667b4e41ffc028901f6/corpus-import-001.json` — SHA-256 `e6f54754e47c1538f7dc767e4fe17277e057e5e6bc75e73727c90b6bc517f38a`.
- `commit_98770e97dacea0f436e137dffbf5e20244d2f6caa410ef217f7286b8eaa252a3`; session-owned: True; receipt SHA-256 `13289670e5a9425f21618450cc03df9947d94c43294daf0f97d9286133ab87ee`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_98770e97dacea0f436e137dffbf5e20244d2f6caa410ef217f7286b8eaa252a3/corpus-import-001.json` — SHA-256 `4aaa27f75eee6a63a69a19f9312a40b912be09ecd6ae62ce1805b09abb19868a`.
- `commit_99186868747b55182b8fca440b9882fc3e249c61221200131f6289092886b5c3`; session-owned: True; receipt SHA-256 `128388460f9f67773bf18ebffb4a6c7aedc46cab7744d1232de604c9b4ea6ec2`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_99186868747b55182b8fca440b9882fc3e249c61221200131f6289092886b5c3/corpus-import-001.json` — SHA-256 `45423c726a65e04616785ebf446ec067fdd480935ae83b973d61afe4496a4d5c`.
- `commit_9a0921c1942c1bc9d1ebc6fbf3a29f3aaf058c6db17331f1e2342cf5ddefa71e`; session-owned: True; receipt SHA-256 `a498da972aed48c176f8c53d800210b4ebe2fe76a36ce9a7b9ed41fe3bc2d69c`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_9a0921c1942c1bc9d1ebc6fbf3a29f3aaf058c6db17331f1e2342cf5ddefa71e/corpus-import-001.json` — SHA-256 `c141f3790757bf005c5997fd4e3bb767158f2a69451a2db8dc8b6a9fd86241d5`.
- `commit_9aedb7f7d8ab95c910d3900ef10f6cfab7a4ae70e55506970a32700dfbdc89b1`; session-owned: True; receipt SHA-256 `fc258320ae9d0fcac520582ed533b5c530ee943cfd995a1e5e95ec6e8ad95250`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_9aedb7f7d8ab95c910d3900ef10f6cfab7a4ae70e55506970a32700dfbdc89b1/corpus-import-001.json` — SHA-256 `fc6cdf57f62ea8936ab6002f2efa17372dffe858aa68be8a72a96c30f7ac4f58`.
- `commit_9f6d468568437fba2642106da35a0091a801668c8466f22df1da1b816481d3dc`; session-owned: True; receipt SHA-256 `41675c2dee87f7b586aa116faca0b9a73a5e6ee43ca14cb09b368b41e633bad3`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_9f6d468568437fba2642106da35a0091a801668c8466f22df1da1b816481d3dc/corpus-import-001.json` — SHA-256 `3e17cf17150b396ce64ba1e6b64b2db4b75dac99b547b5303bbc5d946197b528`.
- `commit_a10a155d16d4b9f370287a87c1aae7bca480f4c8987ee11523396cc830ab1ae9`; session-owned: True; receipt SHA-256 `35f9194028f0d6055f30827d9cf0f8861f74ca55aa03e979b4f557ec6c4677d9`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_a10a155d16d4b9f370287a87c1aae7bca480f4c8987ee11523396cc830ab1ae9/corpus-import-001.json` — SHA-256 `8a4dd5f3e727f46750e6280199d6cc8c15852ed34ea18dbc38134bde9e618930`.
- `commit_b399cc8df4f1ffd9f98d1e6edec37aa94713eadcb416bd758ca5389f4620b363`; session-owned: True; receipt SHA-256 `810b69df7fd80dd71afd3ee57047f15e31ff1e76d8a3303eb4328c77a1a0eab7`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_b399cc8df4f1ffd9f98d1e6edec37aa94713eadcb416bd758ca5389f4620b363/corpus-import-001.json` — SHA-256 `6843877fca89d139b44c5f8f9c6ca88be527b040d8a24c32f477a4129b6dd27a`.
- `commit_b4b033bfbd1840e8092f7c4c8d15681811f4605f88e862e2c03545445592559a`; session-owned: True; receipt SHA-256 `bb9485f65d1f1affde9d8e5fbda074560a316f4b67d3e4d08300421409eee821`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_b4b033bfbd1840e8092f7c4c8d15681811f4605f88e862e2c03545445592559a/corpus-import-001.json` — SHA-256 `74d9e5db5e7974c070879f774d6b2fbc54ca9ae1340b82fbff49ece715b16500`.
- `commit_b6e37759d409913996548cf06114ac6004b04ed136590bd4730063f08322e881`; session-owned: True; receipt SHA-256 `886fed28dd502072e26015c79c97a97d0dcd1458e05024ae82e731fb2de6b7a9`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_b6e37759d409913996548cf06114ac6004b04ed136590bd4730063f08322e881/corpus-import-001.json` — SHA-256 `932ebc909e256a0bb0b7baafa4751ec9da02c27c28b29a69ad0445dec3a71d12`.
- `commit_b8116d2d8101833d3a3b1d8ab9c85f94a53d5289fbd9c17a35b9a543a9d4b112`; session-owned: True; receipt SHA-256 `4786727450049e3f669f8c732034bd64cf5b933a5d3c900bcf36367b84e3d787`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_b8116d2d8101833d3a3b1d8ab9c85f94a53d5289fbd9c17a35b9a543a9d4b112/corpus-import-001.json` — SHA-256 `5ac9e2a685ff81df24a2811de2bbafcdc6444243c0ed7f217c2a917dc58ebd95`.
- `commit_ba76ae619a02ed427c2b413641e413fe1df1d53fee78dfa4c03bdcb3a77be01d`; session-owned: True; receipt SHA-256 `f366a91371aab3eae01b3e7efddcd3fbecab1420034991c924921e826d70c832`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_ba76ae619a02ed427c2b413641e413fe1df1d53fee78dfa4c03bdcb3a77be01d/corpus-import-001.json` — SHA-256 `4cef0c9215a2a277c7a10fd2a2852f4e3edd50962cb032be3a1fa502f8ba3ce9`.
- `commit_bcf91c14bb3b2a86bd59d14a1ae93448f6e874ae6b566920d3e5363bb08a0093`; session-owned: True; receipt SHA-256 `87735a3225503d18058e45e784995a7971e2e240bc27315d08d210e653a55110`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_bcf91c14bb3b2a86bd59d14a1ae93448f6e874ae6b566920d3e5363bb08a0093/corpus-import-001.json` — SHA-256 `d55cbf9b6de7b6c04ee9f506907d9abe35217efd8d79fca60048d731a00cd5d7`.
- `commit_c30766dc9e1a7859fe6abb818aeb12bd48de102b46610e3514c070ea16c528ac`; session-owned: True; receipt SHA-256 `ed11e109ff085b423cab51e4e4500643cab2b15a876553a16070c41f115d7e6a`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_c30766dc9e1a7859fe6abb818aeb12bd48de102b46610e3514c070ea16c528ac/corpus-import-001.json` — SHA-256 `adfbb579b9e0aab6b0a02c530eaba9936b0f84933a14b760b3eef31dee75bce8`.
- `commit_cfd9e1f6b2f970c9b5b56acd8ff31b8297110c3d51b1500b4704fea388080cbd`; session-owned: True; receipt SHA-256 `55e56c8d0504c6e8e49cdc15e43ed53811d66d675c131accc684db7c2a8270b1`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_cfd9e1f6b2f970c9b5b56acd8ff31b8297110c3d51b1500b4704fea388080cbd/corpus-import-001.json` — SHA-256 `27a27424a440087b84298a43432311b1b318112fa0288cd3f8bef2e4972aae48`.
- `commit_d37dfe47f3cce513c8c5166888c69fbfbffc0372c987854c963ff05765b0094f`; session-owned: True; receipt SHA-256 `1d14da1ec871215f265746f7e406d33f71a1470729be5566440a7b09bfb6185f`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_d37dfe47f3cce513c8c5166888c69fbfbffc0372c987854c963ff05765b0094f/corpus-import-001.json` — SHA-256 `1e29c782c600d74cf601b020ff9a459ac129d4100cf702709f2ae1ed70924276`.
- `commit_d55715604e3d6b4c5d094b4586d948c0423e05e51a69e14f929fabaa1b07f503`; session-owned: True; receipt SHA-256 `06f290ceb426d71af1371f7f246f8d26b22518096cafd7eef417dbf3c4c305b7`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_d55715604e3d6b4c5d094b4586d948c0423e05e51a69e14f929fabaa1b07f503/corpus-import-001.json` — SHA-256 `c43d3b8f24ee01cbdf8cee378368213ca07481920aed70d82887fcbbbe3108c3`.
- `commit_e6b3aca45a16a84ae6b893c7ded6d907dbb7c0660717bbe653577f2ae31c42bc`; session-owned: True; receipt SHA-256 `644d0b290fd1ea6b15caa60b7e8e73efc207167fa6297322873e2fd3327e7785`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_e6b3aca45a16a84ae6b893c7ded6d907dbb7c0660717bbe653577f2ae31c42bc/corpus-import-001.json` — SHA-256 `6fdbaf757067031763775fd44be1b336fba1bb5e951fe6a15b99a0fea615f23c`.
- `commit_e877cc764f76921074d75d880dc99f2f481d1f4d3b11aee7aba2fd1978691173`; session-owned: True; receipt SHA-256 `918cac60d1ea89d580e246764383891db60187db77dd232d93f742dd68b39da5`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_e877cc764f76921074d75d880dc99f2f481d1f4d3b11aee7aba2fd1978691173/corpus-import-001.json` — SHA-256 `c7ff623e5bb9c0c995d5e13765dfd64d4efaa5fa2c23188a67218fb3725de8ce`.
- `commit_edc66c8d63ec5efa4770e3421f97d0469b08c1612aefa4c3dc3890f3cf424432`; session-owned: True; receipt SHA-256 `dc13ed8c7bf7f33b0662d3e9bfaeb0d5b8f0066708d71c39157ae91c13e28879`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_edc66c8d63ec5efa4770e3421f97d0469b08c1612aefa4c3dc3890f3cf424432/corpus-import-001.json` — SHA-256 `cc8b22068ad65277e50f27b2597b2e20567d137441c89f747831acae9b3a7bfd`.
- `commit_ee9772d8e0ae5c03c5e440078cc0704994efd4d2b0ff51da1c18a55aa6b880e9`; session-owned: True; receipt SHA-256 `c6acb19a7d657c5e786218f00140a0559a0cb6fc3c63e1e881f424915c243304`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_ee9772d8e0ae5c03c5e440078cc0704994efd4d2b0ff51da1c18a55aa6b880e9/corpus-import-001.json` — SHA-256 `307e6cf468043438f368c89d8a6f2686a65d16b9be33dc240da9bc21203f9e1b`.
- `commit_f30a9ed3f6648d52862a7f1b31813049395e60988ac3cb18fc9b2c3ea83c827f`; session-owned: True; receipt SHA-256 `8b582b7f8dca0983f22ba5ef21126e7b48d846f99dbcb4e7084b8ab5d048edca`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_f30a9ed3f6648d52862a7f1b31813049395e60988ac3cb18fc9b2c3ea83c827f/corpus-import-001.json` — SHA-256 `6c3fb4d06e9603744fe15230b7042618263376a66174fbc662d4a2abd954e251`.
- `commit_f56172f12096c276566699d3417f9dda1a833685b38482922dcfa40927c34994`; session-owned: True; receipt SHA-256 `8a5b4869e95db19c827db06b7ce1a4f299c04c388f0f79aaff4daf1ef2f8080a`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_f56172f12096c276566699d3417f9dda1a833685b38482922dcfa40927c34994/corpus-import-001.json` — SHA-256 `e1b0770a41b4366db9d348e3cf5052cdb2e191f3d018a747fa9c52040be36a01`.
- `commit_f66a83e6dfaed3f6f595b56dd19935ced05b3f70fdccc5671c85b5aefea6c5dc`; session-owned: True; receipt SHA-256 `89181b85470a1b580a3d251cc84dc91c376938e0f2ccdbb3c7ceef4b9de7353d`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_f66a83e6dfaed3f6f595b56dd19935ced05b3f70fdccc5671c85b5aefea6c5dc/corpus-import-001.json` — SHA-256 `92b71d9fd93d75b08a5a66e7494cc0696a787a921bda840a43547ac63ac756b4`.
- `commit_f9082867d6698c4658715548de042a002bce35732b233fd49a795024dc4175c4`; session-owned: True; receipt SHA-256 `5564e29b43b829bfa0a5b5925eb57e02951d2e55c157bf5afbfb16eb94ac87a4`.
  - `research/corpus/expansion-20261026/semantic/state/v1/commits/commit_f9082867d6698c4658715548de042a002bce35732b233fd49a795024dc4175c4/corpus-import-001.json` — SHA-256 `ce0a6779ac1df4441310ec26ae55b218ffd20ecfe0a1f28027317fb6ac6e03c7`.

## Session evidence

All paths below are under research/corpus/expansion-20261026/semantic/state/v1/drafts/ParallelGhsa/.

- `baseline.json` — SHA-256 `7469c432ef886b094f287524397f681fb8229c2836aa57bbbfe9896494341a4a`.
- `immutable-baseline.json` — SHA-256 `4a12590bad28976c66981d4a870dbe13e73582b43b224bc9a466ab55f6f44b22`.
- `runtime-launches.json` — SHA-256 `365af0ff3ecb68cc581b2571840349bb10665c3976acdfb3a196a2d1fb20c746`.
- `progress.json` — SHA-256 `9d347354f8014384245c2b22172fa0a5d58e6fd958f5a82fb7d769076d3cb98c`.
- `delta.json` — SHA-256 `8644047fc1028a486ed1c4116fb02bc48e30b4f0d66e2c552c3767c5a9fface8`.
- `baseline-validation.stdout.json` — SHA-256 `f16110165468556dfdca24cbc3d9a9b32e9e491d28024116f2111e0208b01216`.
- `committed-review-pins.json` — SHA-256 `8725f8ca78a1a142ea314ddaf80fa1e03da2b3c11ae3f09bd3c293ba81280773`.
- `runtime-launch-author_a2.json` — SHA-256 `8901d514d65339c38bfcd805ccfd23f067c605a95976e323c229730a65178a4c`.
- `runtime-launch-author_b2.json` — SHA-256 `9d797259426d140e158d77aac8c60239409ceaedeeb7e5b5e889294991a69e6e`.
- `runtime-launch-author_c2.json` — SHA-256 `9803945bac5442e8b56e2aced2957e336ac9b07c4814604fc8c1b6f0e17a5d79`.
- Independent review `review-A-0001.json` — SHA-256 `ad247e2263b8b8cfb45677c24561509f9659d1fab370746b34b10565ca325313`.
- Independent review `review-A-0002.json` — SHA-256 `61b16b573e4f068579b1f38e37f9732a97ae54a0b2bb363cf242e87de7d6d367`.
- Independent review `review-A-0003.json` — SHA-256 `ef060ab63f740d2da0c41b10aeda085b8fef507f25b2b67923ac531ad37d66a7`.
- Independent review `review-A-0004.json` — SHA-256 `b129553de673cdc0713635335f1592d1f5fea37f1469557caffce02a43fba9b8`.
- Independent review `review-A-0005.json` — SHA-256 `2a0602fa5c1c8e423e76d7ec5b08e2f9c7612135b07fd6aee50ebee37faa18d3`.
- Independent review `review-A-0006.json` — SHA-256 `925c4d37b35958e22cf8613afa1314916037cffaf70ddd55e92f3602cbbb3062`.
- Independent review `review-A-0007.json` — SHA-256 `a9b593a4afc403e560d7d97a832f9a56a0a386af619a16a563181cb7b533dd7d`.
- Independent review `review-A-0008.json` — SHA-256 `aa7864941238b9713c4ab305881539d4d3bfb1e84b9d6bf25bc40cdccb2e1b90`.
- Independent review `review-A-0009.json` — SHA-256 `a05b3f86c3cc002da6af50a4fbdded431c3c213db6633d925e26ba129e6f3bbc`.
- Independent review `review-A-0010.json` — SHA-256 `91755339c744d5de36bc6bdf255c99663ddc575082d78b52633556859214704b`.
- Independent review `review-A-0011.json` — SHA-256 `f13ef3cc9f9815fc56001e1f574435eaceb4f10c0594632227cc8d5fe3024b9b`.
- Independent review `review-A-0012.json` — SHA-256 `d94f2b0292c4ee8de1302799c489d63db485e7bc6a0fee9ca634ec94f978dc13`.
- Independent review `review-A2-0001.approval.json` — SHA-256 `4e93a0595b0c39109f1d85f757a2dcc7b575a926a0cabc98f806c89cc96da2ad`.
- Independent review `review-A2-0001.json` — SHA-256 `32fb7fb0f7a25acb84ee9dcc5c93b100e6aeb85d1d90a6853e0638805a0609dd`.
- Independent review `review-A2-0002.approval.json` — SHA-256 `f946cc1386c294c519cb9c784d07f948433a9f0bfa4f35ada549fd7dc333e704`.
- Independent review `review-A2-0002.json` — SHA-256 `08b15e12e2fc53aad9303fff0a183e729851b1e82e6656c06c64c50a028293bc`.
- Independent review `review-A2-0003.json` — SHA-256 `42fa6504a26044d7390269c3828157e30a9c7bb6625ed3011ddee79336001c2c`.
- Independent review `review-A2-0004.approval.json` — SHA-256 `357eb6411e761a9630be85a79a5bf07f2cb13c333e7300aee0a3cc77cff1bc30`.
- Independent review `review-A2-0004.json` — SHA-256 `bae6245cf6ef214ca27adf8024eaa339809ea33e74908de72ac08d59644d1a5a`.
- Independent review `review-A2-0005.json` — SHA-256 `a7214450bde3fc6f82d841d40af9aabaf73aebe4c2c2f9100394bea09b0f28f5`.
- Independent review `review-A2-0006.json` — SHA-256 `5c2d59afa2da38bc929437db1f81d19635e180e24564d9c27abc51747a54d780`.
- Independent review `review-B-0001.json` — SHA-256 `4596883463bb26b1257b4f88871581b7c7a2b68779741f9835ac806f38f2c70e`.
- Independent review `review-B-0002.json` — SHA-256 `d1da175be3db095c4e73abbdd0060d1fb0f0f0e2de70d541df807eb0a346bd46`.
- Independent review `review-B-0003.json` — SHA-256 `33f682e2b92a753a73ff40def77d2bc75eda50a74e6a52dfea494d34874a4990`.
- Independent review `review-B-0004.json` — SHA-256 `c9f11f8f2ed022559a31e2a8507c9bb43d01c89c3ec5ca8bd67531980df46610`.
- Independent review `review-B-0005.json` — SHA-256 `28f8a17d0c9d04cb7ec05b547eb80f3dc825f4b08bb6fad8346a771d95e7ce64`.
- Independent review `review-B-0006.json` — SHA-256 `69a4eb447e93e04d1481577f7f328c57daebeaa35ed0106e20208213b8d4e956`.
- Independent review `review-B-0007.json` — SHA-256 `d1bfea1c6614d570c4193ed75c71183c441c2d624b23df8c684b47e02e438c75`.
- Independent review `review-B-0008.json` — SHA-256 `74fae8fa4863dc9ffe08354d752580b5bc8821938917eb93a3d05c0ac2775859`.
- Independent review `review-B-0009.json` — SHA-256 `7d1dda1fded23a961bfce0e3c17971d8b24426b8c2eab1d326c687c9a1bfe6ad`.
- Independent review `review-B-0010.json` — SHA-256 `e341d13c5b580474c2e1b9276cd22974b54ea1bdb6ca1343ad9ab6d41d585c07`.
- Independent review `review-B-0011.json` — SHA-256 `5d85ec8d9a32662a9f88567219536062e98ba347233e93548d0d5403174a76cc`.
- Independent review `review-B-0012.json` — SHA-256 `537edfbea2770b27c7a87fb838417f433a30c413d88959bf6ea6af7be4f94bae`.
- Independent review `review-B2-0001.final.json` — SHA-256 `6cd4a452d100e4c64ad22ab93d592ee45ab7b77e1342e90a2365846bfd2fe4b3`.
- Independent review `review-B2-0001.followup.json` — SHA-256 `a4f1cedda8a8957dd5faca6b24ee9617aa5e25197e21346b422aff5c13b93432`.
- Independent review `review-B2-0001.json` — SHA-256 `86e23132513aba93598874f3e310fd1225cd206aa0eca096169ae7aa1e421ba5`.
- Independent review `review-B2-0002.json` — SHA-256 `25846749ad3189b411da1c1def8254d9620d9ee81f1a9a3aede96277ff7d9a70`.
- Independent review `review-B2-0003.json` — SHA-256 `55c1be530f9787489b1517185668ac7100e552cc6a2158646a9968dc35d15024`.
- Independent review `review-B2-0004.json` — SHA-256 `77f15499844903393a6cae9594d921dd3653a6a69868ca57b13e4ba1221a4af7`.
- Independent review `review-B2-0005.json` — SHA-256 `caabc1b74ea05ab36d81b705a841088047c6635229b05e319e016ef81ce25a0a`.
- Independent review `review-B2-0006.json` — SHA-256 `5f66b66ea6c0cfa28d39fc3d2ee7279e725f2f1b82ff2f73d29497f5c487bd34`.
- Independent review `review-C-0001.json` — SHA-256 `9fb83a405430e4366bf2d001451d68c2ed6dd1d8291d25cc265a8d0c2d77d4b6`.
- Independent review `review-C-0002.json` — SHA-256 `857369e5b01a3c517101ee0fc1c6d092234f00e6186903fbb0bbcc3b0a9c65b9`.
- Independent review `review-C-0003.json` — SHA-256 `ddcdce05ce724d56c285740ed7e89448536be7eba95da95c2c8c0c5cac8b13c3`.
- Independent review `review-C-0004.json` — SHA-256 `a83755bda618257877f04279cb154c29e1734caa5718c34892a42fd924dc62c2`.
- Independent review `review-C-0005.json` — SHA-256 `25a5c7dd47ef2d84674761061c4b8269854ff6ab240d6b94519d721852102609`.
- Independent review `review-C-0006.json` — SHA-256 `ad9ce0bef49214e0177f9cf646cb9cb671ceb23e8f28f8be8609f812a39f3e06`.
- Independent review `review-C-0007.json` — SHA-256 `b7218ed191600449628b7039d5902c07a0c359226bced12e73677440b3365238`.
- Independent review `review-C-0008.json` — SHA-256 `758dbd01d3a73ddca5e443e698abb79aac7fd4d1af70322eed085e67a074a832`.
- Independent review `review-C-0009.json` — SHA-256 `a813eb5d6f02cc148b6a052943610768c88392b809937b302d0481dd940ff01d`.
- Independent review `review-C-0010.json` — SHA-256 `21b7d58b26f305ee676d5305b42fe76bdbbb08ce9270f680a1a681dc7ce2f94a`.
- Independent review `review-C-0011.json` — SHA-256 `5e418c92efe6aa18d1894e53b47daa314843179a09def3a2b99a34bea735bf32`.
- Independent review `review-C2-0001.json` — SHA-256 `b23d009a9e3d1f406d528808569755adb69ffe0f2181b8453f156c3038a3b437`.
- Independent review `review-C2-0002.final.json` — SHA-256 `5792f0e5ee225b5b983a755ad5ab955994be9361747922e47234c20f6ed39698`.
- Independent review `review-C2-0002.json` — SHA-256 `75d58cf747b3a328d92744c599ecd968626914d7e7c6e9b8844b1fb2e96669c7`.
- Independent review `review-C2-0003.json` — SHA-256 `fb3976c854c8500e5d1d6ed1088969c31ddd42fab236051ee04fbd24f0efa890`.
- Independent review `review-C2-0004.json` — SHA-256 `b592240a997acf39d8100bce4c62965afab1347285253e75ff803aba6ec7bc2d`.
- Independent review `review-C2-0005.final.json` — SHA-256 `7294e86d897d98096a4e0da19882b3570023d6f962a04991a712c83eb2c29a29`.
- Independent review `review-C2-0005.json` — SHA-256 `4f275cc974840b390c6038144902d02457d2f589dfecc894c0f142ed48c3c4f4`.

## End-of-day agent reports

- `research/corpus/expansion-20261026/semantic/state/v1/drafts/ParallelGhsa/stop-20261029-author_a2.json` — SHA-256 `f56a57c5d0c1fb2708764c83b939533ba3ede44ee00bc117b761818f9413d195`.
- `research/corpus/expansion-20261026/semantic/state/v1/drafts/ParallelGhsa/stop-20261029-author_b2.json` — SHA-256 `b8f3eac44ee85a67f3c0e2eb900c7fc6a4a0c39f6844debe9cf8ef6e445e209b`.
- `research/corpus/expansion-20261026/semantic/state/v1/drafts/ParallelGhsa/stop-20261029-author_c2.json` — SHA-256 `b27d64e966add085c76ac8d9772740214dadddba56c035a32b3722a4068a66c5`.

On explicit user resumption, continue the owned packets from the recorded drafts and read/unread checkpoints. Reserve disjoint GHSA packets only after each worker commits its existing packet. Do not steal reservations, repeat completed records, alter pins, weaken validation, or treat drafts as completion. Current blockers and exact ownership are recorded in progress.json.
