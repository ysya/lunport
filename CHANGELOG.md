# Changelog

## [2.12.0](https://github.com/ysya/lunport/compare/v2.11.0...v2.12.0) (2027-01-02)


### Features

* **aws:** connect to EC2 over Session Manager and to Amazon RDS ([#62](https://github.com/ysya/lunport/issues/62)) ([3412d00](https://github.com/ysya/lunport/commit/3412d0059ae74e44bd06590296f9cb6b01a99036))
* **aws:** group profiles by account and give each EC2 and RDS row one next step ([#68](https://github.com/ysya/lunport/issues/68)) ([0eaf443](https://github.com/ysya/lunport/commit/0eaf44316ddaaa6911c6490a2b044baa05650a8e))
* **desktop:** open AI questions without raising Lunport and clarify AI access for new hosts ([#66](https://github.com/ysya/lunport/issues/66)) ([48f3998](https://github.com/ysya/lunport/commit/48f3998b9a571f19c30518262dfb240bae451412))
* **desktop:** show AI access in host details and on cards, and open its settings on a row ([#67](https://github.com/ysya/lunport/issues/67)) ([9b32304](https://github.com/ysya/lunport/commit/9b32304f93e538aa8c3a59ca11a836e7d1f794fb))
* **gcp:** use several gcloud folders side by side as Google Cloud profiles ([#73](https://github.com/ysya/lunport/issues/73)) ([7881759](https://github.com/ysya/lunport/commit/7881759b81df650c8928655c4cdf21c2e425f2c9))
* **mcp:** let clients propose AWS Session Manager hosts ([#65](https://github.com/ysya/lunport/issues/65)) ([2ff920a](https://github.com/ysya/lunport/commit/2ff920a73acbd7e6026feeeb6be1310ddaeafcda))
* **mcp:** offer AI access for a new host in its approval window ([#69](https://github.com/ysya/lunport/issues/69)) ([3689381](https://github.com/ysya/lunport/commit/368938194a696693578f5df286161a54ccdc4f05))


### Bug Fixes

* **desktop:** keep the gaps in the host selection bars and the Workspace header ([#72](https://github.com/ysya/lunport/issues/72)) ([db58adc](https://github.com/ysya/lunport/commit/db58adcdb14370a99d2eaeb73521b7c62debf679))
* **desktop:** restart to install an update and keep the gaps beside its dot ([#71](https://github.com/ysya/lunport/issues/71)) ([cb64d31](https://github.com/ysya/lunport/commit/cb64d315122698f1fe061301b92bb34cdd535674))


### Performance Improvements

* **sync:** wake devices with change notifications and reduce relay storage reads ([#61](https://github.com/ysya/lunport/issues/61)) ([c238cfb](https://github.com/ysya/lunport/commit/c238cfbec3223f40cb935335d032c0f97501340a))

## [2.11.0](https://github.com/ysya/lunport/compare/v2.10.0...v2.11.0) (2026-12-17)


### Features

* **desktop:** add four interface languages, clarify Google accounts and improve SQL browsing ([#59](https://github.com/ysya/lunport/issues/59)) ([fcbf9b6](https://github.com/ysya/lunport/commit/fcbf9b678a4058c6b6ab0916102ea268983f73f3))

## [2.10.0](https://github.com/ysya/lunport/compare/v2.9.0...v2.10.0) (2026-12-17)


### Features

* **desktop:** separate terminal themes and streamline settings and connections ([#57](https://github.com/ysya/lunport/issues/57)) ([3b64f6d](https://github.com/ysya/lunport/commit/3b64f6df4428bcfba9126fc44e59db2fbc2f0afc))

## [2.9.0](https://github.com/ysya/lunport/compare/v2.8.0...v2.9.0) (2026-12-16)


### Features

* **desktop:** switch windows from the macOS Dock and optionally close Workspace with the last tab ([#55](https://github.com/ysya/lunport/issues/55)) ([a708db3](https://github.com/ysya/lunport/commit/a708db3329add9c270cb3cb5b185447efe48c9d8))

## [2.8.0](https://github.com/ysya/lunport/compare/v2.7.0...v2.8.0) (2026-12-16)


### Features

* **hosts:** drag hosts into groups and prevent dropdown crashes ([#53](https://github.com/ysya/lunport/issues/53)) ([d9cce67](https://github.com/ysya/lunport/commit/d9cce67b1883a746b35710d0166b14b60a0a8c7e))

## [2.7.0](https://github.com/ysya/lunport/compare/v2.6.0...v2.7.0) (2026-12-14)


### Features

* **appearance:** add six color themes ([#51](https://github.com/ysya/lunport/issues/51)) ([d5203d1](https://github.com/ysya/lunport/commit/d5203d1cba778ee64093f8821851042fbf41e610))
* **sync:** edit the library offline and merge what devices changed apart ([#48](https://github.com/ysya/lunport/issues/48)) ([39916fd](https://github.com/ysya/lunport/commit/39916fd403742c43101d7df801c1c616ea91c988))


### Bug Fixes

* **desktop:** keep the color of translucent backgrounds and borders ([#52](https://github.com/ysya/lunport/issues/52)) ([efe5736](https://github.com/ysya/lunport/commit/efe5736a8d89bb2f52e170731c76cad70ff2ed3b))
* **relay:** keep a sign-in whose renewed tokens never arrived ([#46](https://github.com/ysya/lunport/issues/46)) ([09ebfe4](https://github.com/ysya/lunport/commit/09ebfe4e692386166276c36358b9d222a228a024))
* **sync:** keep new hosts' passwords and send every waiting change ([#47](https://github.com/ysya/lunport/issues/47)) ([e24c85a](https://github.com/ysya/lunport/commit/e24c85abae6d71a83629733fbfdd1cdc1394e9ab))
* **sync:** keep the other devices syncing after one is removed ([#49](https://github.com/ysya/lunport/issues/49)) ([772cbcf](https://github.com/ysya/lunport/commit/772cbcf2748024e45a5edd2054081b5e0ef3b255))

## [2.6.0](https://github.com/ysya/lunport/compare/v2.4.0...v2.6.0) (2026-12-13)


### Features

* **desktop:** streamline host workflows and soften dropdown shadows ([#32](https://github.com/ysya/lunport/issues/32)) ([669732f](https://github.com/ysya/lunport/commit/669732fa69ea40ffad6628d7e2ce309e552e2e5a))
* **terminal:** show the connection's state and reconnect sooner ([#44](https://github.com/ysya/lunport/issues/44)) ([6410d98](https://github.com/ysya/lunport/commit/6410d983dceea0587b9c6bbfd501f65a8a59b828))
* **tmux:** add window and pane actions and tmux tools for AI clients ([#40](https://github.com/ysya/lunport/issues/40)) ([c0f6d11](https://github.com/ysya/lunport/commit/c0f6d11e7634c7ba33aab19355473690c6e562af))


### Bug Fixes

* **cli:** ask in the app before a terminal outside it connects ([#39](https://github.com/ysya/lunport/issues/39)) ([d02fe76](https://github.com/ysya/lunport/commit/d02fe76a6dcce1cd86fcabea5a8a9a3a4d7ef313))
* **desktop:** draw Powerline and Nerd Font symbols in the terminal ([#43](https://github.com/ysya/lunport/issues/43)) ([53d70d9](https://github.com/ysya/lunport/commit/53d70d9a26838c79715536402bb8417a68c50c0e))
* **desktop:** make hover recolour tab names, links and icons ([#41](https://github.com/ysya/lunport/issues/41)) ([324eceb](https://github.com/ysya/lunport/commit/324eceb4702505b7dfd25b31a5aa759e3a7db8c1))
* **desktop:** resolve UI logic conflicts and remove unreachable surfaces ([#38](https://github.com/ysya/lunport/issues/38)) ([956cae2](https://github.com/ysya/lunport/commit/956cae227001e7a05021a2a28a07d2695e50b3eb))
* **desktop:** send Tab to the shell instead of moving window focus ([#34](https://github.com/ysya/lunport/issues/34)) ([06998d7](https://github.com/ysya/lunport/commit/06998d71c4d95a5b0bc68a70a56ec65c4a14dd2b))
* **ssh:** wait for a slow terminal instead of dropping its output ([#37](https://github.com/ysya/lunport/issues/37)) ([33b7062](https://github.com/ysya/lunport/commit/33b70623d2ecb986c09e6b3989acaf633dd82379))
* tighten AI approvals, terminal history and sync polling ([#35](https://github.com/ysya/lunport/issues/35)) ([6ddbe0e](https://github.com/ysya/lunport/commit/6ddbe0ef732e4f39720fffca67d1d3c2f675f88f))
* trim idle sync work and bind updates to their release file ([#36](https://github.com/ysya/lunport/issues/36)) ([c2bda23](https://github.com/ysya/lunport/commit/c2bda23db2631f43ea68ffe3ec6b3d686e04e676))


### Continuous Integration

* **release:** check a stable version against the beta channel before building ([#42](https://github.com/ysya/lunport/issues/42)) ([672eb11](https://github.com/ysya/lunport/commit/672eb11a345c439b11dd266a05cbdfeb8dcb839f))

## [2.4.0](https://github.com/ysya/lunport/compare/v2.2.0...v2.4.0) (2026-12-04)


### Features

* **desktop:** add the native GPUI desktop with AI access, files and editing parity ([#26](https://github.com/ysya/lunport/issues/26)) ([479b632](https://github.com/ysya/lunport/commit/479b632204516f7c9ba5df7eef71f36d4c5955ff))
* **desktop:** release the native GPUI desktop ([7af6247](https://github.com/ysya/lunport/commit/7af6247cc3d0622599512051258fb35054be3218))

## [2.2.0](https://github.com/ysya/lunport/compare/v2.1.0...v2.2.0) (2026-12-02)


### Features

* **console:** add the console pane with schema tree, editor and paged results ([f8d8c9b](https://github.com/ysya/lunport/commit/f8d8c9b1816600ef00a458798fe4d93a1b04d9e7))
* **console:** add the console session controller, statement splitting and schema completion ([b6390d0](https://github.com/ysya/lunport/commit/b6390d08c61aa92172c67479e35891a318a35b2c))
* **console:** browse tables and inspect result rows ([e49ec65](https://github.com/ysya/lunport/commit/e49ec654c34eb53afb70f9835e53ff244ecc2040))
* **console:** keep results for each document of a console ([5595c49](https://github.com/ysya/lunport/commit/5595c4994e08f668403f6208b502551fb75e55f0))
* **console:** offer Reconnect beside the changed-settings notice ([e55a18c](https://github.com/ysya/lunport/commit/e55a18c7959b139ce5f6eb57620fa92d9db81ce7))
* **console:** open database tabs beside terminal tabs ([7d3a540](https://github.com/ysya/lunport/commit/7d3a5400e34baf0684103743ba860633aa7ce926))
* **console:** open the console from Databases and describe it in the guide ([17b29b9](https://github.com/ysya/lunport/commit/17b29b9fe17ba11a86993dce62b208f9a24f9fc8))
* **console:** read-only database console ([c066f9e](https://github.com/ysya/lunport/commit/c066f9e93be4b13efb228c9e286aee822aee91ae))
* **console:** say that a console's other tabs share its kept-results room ([5fdbf56](https://github.com/ysya/lunport/commit/5fdbf562c2fcaf3182fd393aad7c339bbedd5e9a))
* **console:** show an unverified connection and changed settings on the connection button ([27674e0](https://github.com/ysya/lunport/commit/27674e0d7e2233ba8af0e83395e139c339fb0cbb))
* **console:** streamline the database workspace ([e761719](https://github.com/ysya/lunport/commit/e7617191f96f62dfba5c4784dd9fd16d3a816fdc))
* **database:** hold a persistent read-only console session on the Cloud SQL stream ([4b39402](https://github.com/ysya/lunport/commit/4b3940257602c4a62816946782ec12691017741b))
* **database:** open console sessions from the app and close them with the workspace ([b197715](https://github.com/ysya/lunport/commit/b1977152d3e690ab0acb1b2c3283a6441bb14b55))
* **database:** read the schema tree and export kept results as CSV or JSON ([bd7ae34](https://github.com/ysya/lunport/commit/bd7ae342c6a56ea1d5233383c3ec1bad44fd1335))
* **databases:** add a PostgreSQL upstream with password sign-in ([d35d465](https://github.com/ysya/lunport/commit/d35d465146f187f58d4f8b05dd5ed732598f61c2))
* **databases:** add server and file sources to the saved database record ([05a2b39](https://github.com/ysya/lunport/commit/05a2b39b24b39d71ed9e75c02706abeee6c033e3))
* **databases:** add the PostgreSQL connection editor ([444af43](https://github.com/ysya/lunport/commit/444af43b02cc6aeeae05bb9fdbe9e119506c17bb))
* **databases:** add URL parsing, connection test and sign-in commands for the editor ([8c65c36](https://github.com/ysya/lunport/commit/8c65c3626b01387073243070588cb0655095e0a7))
* **databases:** fit the Databases page to both kinds of database ([a5dacfc](https://github.com/ysya/lunport/commit/a5dacfc016f71d1c759ad228a2e7c0304186b540))
* **databases:** import the PostgreSQL connections an earlier beta kept on this device ([e3d90f1](https://github.com/ysya/lunport/commit/e3d90f1480579d41311c24fd7fd040329b247196))
* **databases:** keep a library database's password in the library ([396f63c](https://github.com/ysya/lunport/commit/396f63c90f637114f1b3d5f2df7820904b29e10f))
* **databases:** keep database sign-in passwords in the keychain or in memory ([9c74c9e](https://github.com/ysya/lunport/commit/9c74c9e9e294654608e4ed1d6922590fb387148f))
* **databases:** negotiate PostgreSQL TLS with certificate verification modes ([3a63ad3](https://github.com/ysya/lunport/commit/3a63ad38d064ea9089ae8e3f5d6dd342671823f9))
* **databases:** open a database's details from its row ([3a02479](https://github.com/ysya/lunport/commit/3a024799facd452db4a739377fd860ce89d32644))
* **databases:** open database details and the editor as drawers ([863768e](https://github.com/ysya/lunport/commit/863768ec2a0f31a2dadd779d6d916f767a257bae))
* **databases:** open the console on PostgreSQL connections, read-only by transaction ([9c38f70](https://github.com/ysya/lunport/commit/9c38f70401002cc9a17d1efdf97c637542894c9c))
* **databases:** parse PostgreSQL connection URLs ([6385691](https://github.com/ysya/lunport/commit/6385691c67fc08cc04c62c23a1d6e903206a68ec))
* **databases:** reach a database server directly or through a library host ([12cdfa6](https://github.com/ysya/lunport/commit/12cdfa6b6f7d7cba94f049d983ef711eb247c566))
* **databases:** say where a saved password goes ([92ee15d](https://github.com/ysya/lunport/commit/92ee15d02a0a8a0e251b559428559c9cd721b1d8))
* **databases:** show PostgreSQL connections on the Databases page and in the console ([51b2fb6](https://github.com/ysya/lunport/commit/51b2fb68a02cc9434794d6cbf5fb14c6c5482373))
* **mcp:** add per-database SQL access policy ([0c754a8](https://github.com/ysya/lunport/commit/0c754a8271a33bee158affe243c840cd1a713bfe))
* **mcp:** direct Cloud SQL queries and approved writes ([aa96162](https://github.com/ysya/lunport/commit/aa96162595e72ad48a546e5a09c0709e26a75cdd))
* **mcp:** enable direct Cloud SQL queries and approved writes ([9d9ed24](https://github.com/ysya/lunport/commit/9d9ed24ab2fcab942a8f62a6c6424d58d1b331ab))
* **mcp:** let an AI client suggest a grant's justification and length ([#23](https://github.com/ysya/lunport/issues/23)) ([745e48e](https://github.com/ysya/lunport/commit/745e48e1e55acb9768f832a59a554388d1eab8fb))
* **mcp:** propose and list PostgreSQL connections ([7d188e9](https://github.com/ysya/lunport/commit/7d188e933d31e37a142471c4b7001c01407acf46))
* **mcp:** run AI SQL on PostgreSQL connections ([13cf49a](https://github.com/ysya/lunport/commit/13cf49a35c9e85ece3049950fec2990d4fdb0909))
* open settings in a dedicated window ([45f2159](https://github.com/ysya/lunport/commit/45f2159504ee1d2263ea5960b1576c6dcada6925))
* promote the database and terminal workspaces for 2.2.0 ([#25](https://github.com/ysya/lunport/issues/25)) ([6ca4807](https://github.com/ysya/lunport/commit/6ca4807d7bb12336ce1f840f7b0ba5595e67c985))
* separate connections from the session workspace ([7fcefe9](https://github.com/ysya/lunport/commit/7fcefe943b0c96c25317ec61effae40f822dc6b2))
* **settings:** centralize AI access controls ([9834a61](https://github.com/ysya/lunport/commit/9834a61f5d0d8dae3af10097757a477f4f77be19))
* **settings:** list every database kind under AI access ([41f1155](https://github.com/ysya/lunport/commit/41f1155093a151d56dfa9cc7c329f161a8d155e1))
* **sync:** carry a database's keychain password into the library ([d70e952](https://github.com/ysya/lunport/commit/d70e95221a74249f2f0e8593c205dc88f6f235bf))
* **sync:** let a password record belong to a database ([63d29c2](https://github.com/ysya/lunport/commit/63d29c223f487fd0c1af1ad4b4306344f3832118))
* **sync:** read and change a database's saved password in the library ([80d1f9d](https://github.com/ysya/lunport/commit/80d1f9df7b89dbff0e069a8756a16562aedce36a))
* **terminal:** add remote tmux workspaces ([a4ff27d](https://github.com/ysya/lunport/commit/a4ff27d3da9e5992e399f8a5a86bbdc9618738e4))
* **terminal:** remote tmux workspaces ([4d643c5](https://github.com/ysya/lunport/commit/4d643c5afdfd309fbeb1b50c2a844cd5e9f5dd41))
* **workspace:** add an explorer of every saved database ([a1f7a0d](https://github.com/ysya/lunport/commit/a1f7a0d624b43983bc63a743ccae371bad852947))
* **workspace:** dock an SSH terminal under a database ([a753ee2](https://github.com/ysya/lunport/commit/a753ee27addbcb2637e9e9c14214ab2a3361b5e7))
* **workspace:** open a table in its own tab ([20bc034](https://github.com/ysya/lunport/commit/20bc0348f46f5c666a30a4b3a87468594f71d6e6))


### Bug Fixes

* **console:** cancel a running query on close, refuse COPY through the client, and say what was kept ([5a1b72e](https://github.com/ysya/lunport/commit/5a1b72eb355611507ca0f1f380b04aa72e1b22b3))
* **console:** keep a closed tab closed, widen the cursor rule, and publish immutable run state ([d472038](https://github.com/ysya/lunport/commit/d472038c8fa58125bed44660c9983a796e73347b))
* **console:** keep a run's session change when its document is gone ([cee2647](https://github.com/ysya/lunport/commit/cee2647ac132ef8c484a592df39f1de9230a97ca))
* **console:** release a closed tab's route after its cancel request goes out ([714e3dc](https://github.com/ysya/lunport/commit/714e3dc82425df64502c0998e723fddcc1ce867a))
* **database:** cancel only the person's console run and name why a session ended ([ad5641c](https://github.com/ysya/lunport/commit/ad5641c15caad0a10b2237938fcb3ea105dfca2f))
* **database:** end a closed tab's session at once and refresh a cancel past its grant ([44bef7d](https://github.com/ysya/lunport/commit/44bef7d12330d0c49557d267d041a20fa8f06ee1))
* **databases:** bind a sign-in password to its server unambiguously and under the edit lock ([8961766](https://github.com/ysya/lunport/commit/8961766338eebd9aa196772614ca02022cb11390))
* **databases:** bind each PostgreSQL connection to the server its sign-in was prepared for ([4172181](https://github.com/ysya/lunport/commit/417218146e33b9a1d7a8b00136a2c11a919f06a4))
* **databases:** bound the console's closing statement ([c406352](https://github.com/ysya/lunport/commit/c406352bb24dabac5f949f346d9aa93c69db706c))
* **databases:** close a host path when a database turns to the direct route ([5a814ff](https://github.com/ysya/lunport/commit/5a814ffd847e14ad781f2ffc4cc2e19e61891c59))
* **databases:** close the gaps around read-only console transactions ([b314959](https://github.com/ysya/lunport/commit/b3149599deba5ec9def2d1128dd717215a71c3ad))
* **databases:** do not read the keychain while its password is marked refused ([c22f5c2](https://github.com/ysya/lunport/commit/c22f5c26b4d4408c0847346faee176bbeea642e3))
* **databases:** echo no URL value beside a password in the query ([7dc2058](https://github.com/ysya/lunport/commit/7dc2058b6fd66b33ffdf2d3a1e48df1ee36a68e6))
* **databases:** forget the saved sign-in password when the person chooses not to save ([483b3a3](https://github.com/ysya/lunport/commit/483b3a3782bbc6d3dbd7460eedb77a7338729119))
* **databases:** import earlier connections once per run after a sync ([780246f](https://github.com/ysya/lunport/commit/780246faf9f2c8bd0fc1be1a4993e79766cf5d02))
* **databases:** import earlier connections only once this device has synced ([e648a25](https://github.com/ysya/lunport/commit/e648a250b93e8d0f17257cf55d351c4973fd6084))
* **databases:** keep a connection's CA certificate when its editor saves ([805e7e6](https://github.com/ysya/lunport/commit/805e7e62e4026823a20c658eb1010a2d9bbe01eb))
* **databases:** keep a password the person saved when importing an earlier connection ([067034c](https://github.com/ysya/lunport/commit/067034cb901bb8e4e7ffe4a60965b232f4e2a097))
* **databases:** keep the editor's test result and saved fields true to what is on screen ([00756bf](https://github.com/ysya/lunport/commit/00756bf378f1d2015f1976abab97e25a41fb205c))
* **databases:** name databases of every kind in settings and tidy the new page's edges ([d64cb96](https://github.com/ysya/lunport/commit/d64cb962f5a9030f7c7a97571f918abf7cc23fa0))
* **databases:** never echo an unreadable URL parameter beside a password ([5d0c3cf](https://github.com/ysya/lunport/commit/5d0c3cf0a7dbaebc1aeb2c18cb703a1efccca4bf))
* **databases:** note a require mode that carries a CA ([1ffa29b](https://github.com/ysya/lunport/commit/1ffa29bcdba4b1ad09b8b9070d5483c285ae20f5))
* **databases:** quote nothing from a URL whose userinfo may have been cut ([72bd8e2](https://github.com/ysya/lunport/commit/72bd8e2d64347281ab98bce4ffc1e059db4622f5))
* **databases:** read a superseded library read again and keep a password the store will not forget ([4c4b4e0](https://github.com/ysya/lunport/commit/4c4b4e093c39c2f7e617fb4afc55c329a529e3db))
* **databases:** refuse local-port and grant actions on non-Cloud-SQL sources ([a8c7724](https://github.com/ysya/lunport/commit/a8c77249a9bd3940075dd2c2053dd9d742a5602c))
* **databases:** replace a host path's forward when its target changes ([91ffdac](https://github.com/ysya/lunport/commit/91ffdace6c3cedc4db3361a7c5454e0c07f00dfb))
* **databases:** report the target a PostgreSQL cancel dial used ([61dd7d2](https://github.com/ysya/lunport/commit/61dd7d2c01c5cd4de0f27c66242b6743afb82600))
* **databases:** say beside Forget password that a remembered password may hide a saved one ([ef23cd8](https://github.com/ysya/lunport/commit/ef23cd8ff399b21d6adae142d6ef804d7fdc42ae))
* **databases:** show a refused password and reword the page for PostgreSQL connections ([3564497](https://github.com/ysya/lunport/commit/35644977f60a0a0708d92a4e2615422207a34694))
* **databases:** show the console's own session in its status bar ([71c9184](https://github.com/ysya/lunport/commit/71c91843e11a6f538f4777b0e7d046e56bd64fa9))
* **databases:** stop re-sending a saved password the server refused ([9bc7f8d](https://github.com/ysya/lunport/commit/9bc7f8df59c8e05aea5a48090ff6ee95cd546f83))
* **databases:** tighten the record's CA and options checks ([47ca3a7](https://github.com/ysya/lunport/commit/47ca3a75abde6af577d313751912d6c12b4056c1))
* **databases:** try every address a server's name resolves to ([b516666](https://github.com/ysya/lunport/commit/b51666632423018c291425e9a89a6479d7d6173e))
* **databases:** use a keychain copy until the library holds the password ([f8c0f22](https://github.com/ysya/lunport/commit/f8c0f22d8c609f983584b664c72442eb6e6562d2))
* **databases:** warn beside Forget password when the password syncs ([fda57df](https://github.com/ysya/lunport/commit/fda57dfa291f8ac8bc5fab75130ffad5162e9b37))
* **mcp:** name the Direct SQL grant where AI SQL is refused or offered ([ae6e890](https://github.com/ysya/lunport/commit/ae6e890e9ce628ae11fd446cc714f5e465b15713))
* **mcp:** name the host a PostgreSQL connection is routed through ([184f3f6](https://github.com/ysya/lunport/commit/184f3f6e1ea17956e96ec4bdc380e9eb62abc123))
* **mcp:** report a refused write as refused ([4eb0bfa](https://github.com/ysya/lunport/commit/4eb0bfaeb4f10022affc2fc229558320c50ee5c9))
* **mcp:** report an unanswered commit as uncertain and show the environment for every kind ([2273934](https://github.com/ysya/lunport/commit/227393469becfa51301dc26ef9e2984c4e81d593))
* **mcp:** say that a deleted database takes its saved sign-in password with it ([eacd4e1](https://github.com/ysya/lunport/commit/eacd4e1a8583a106e16e15f610b5371fc2e4987c))
* **mcp:** word the PostgreSQL tool answers and approval rows for what they do ([16f99d6](https://github.com/ysya/lunport/commit/16f99d638889557a8bc52334367948171cd14d51))
* open connections on launch ([173edb8](https://github.com/ysya/lunport/commit/173edb86eede0633253c1df6493adf334a7fdbb7))
* open workspace on the connections display ([bbb9e6b](https://github.com/ysya/lunport/commit/bbb9e6b45f8cd2939042974f3c1d3fb1cd763a0c))
* **settings:** say that AI SQL does not share a database's password ([13de207](https://github.com/ysya/lunport/commit/13de2077e28be2710d7b39025865a6ae4587b8c2))
* **sync:** adopt no keychain password while the pulled Catalog is unread ([a9e3cfc](https://github.com/ysya/lunport/commit/a9e3cfc694812c1ad87a1842d9ef038eeccc1ae5))
* **sync:** check catalog capacity before saving shared settings ([6b1e9db](https://github.com/ysya/lunport/commit/6b1e9dba4baab937c4a3f1ee4004ed133c926f1a))
* **sync:** do not let an unreadable keychain entry stop a sync round ([7a03940](https://github.com/ysya/lunport/commit/7a03940df95236a48c96d011f1ccc30ab0008452))
* **sync:** empty a database password's keychain copy in the sync round ([bc6fbb8](https://github.com/ysya/lunport/commit/bc6fbb8f52fcb0e1e3f917790e393197c6233845))
* **sync:** honor the active polling interval ([d8dbfd4](https://github.com/ysya/lunport/commit/d8dbfd4e997980f2d75613c10f5f6d49cbf351b2))
* **sync:** name, merge and report database passwords as what they are ([1197f81](https://github.com/ysya/lunport/commit/1197f81906fc2765c1e512c38fa1421a0cd63743))
* **sync:** retire concurrent password edits when a database is deleted ([503ceb1](https://github.com/ysya/lunport/commit/503ceb1cdfe0346fb12b504bf1548327abc34955))
* **sync:** say once when saved database passwords cannot be read in the background ([dfad27f](https://github.com/ysya/lunport/commit/dfad27f876593fcad644f9d3d8221a78f73e5054))
* **terminal:** draw prompt glyphs and upgrade dependencies ([c09f1a7](https://github.com/ysya/lunport/commit/c09f1a7d49ddbabdc4d0b01e59212e2d8f36049d))
* **terminal:** find Homebrew tmux over SSH ([40a0b96](https://github.com/ysya/lunport/commit/40a0b9662d8177a7baae1a5eb68d7ceb5008e102))
* use native controls in settings ([a9e1a94](https://github.com/ysya/lunport/commit/a9e1a94978add3b27411ffb50e4dd25d38e1f3c4))
* **workspace:** cancel a closed table tab's preview and test the pane's decisions ([1cb5818](https://github.com/ysya/lunport/commit/1cb5818c2ae7d7f0ddddbd4f99b26e0ad3d721c3))
* **workspace:** say in words that a source's route host is unavailable ([3f919dd](https://github.com/ysya/lunport/commit/3f919ddf65d07535d6d1f85221d0365f5c6ee019))


### Performance Improvements

* **relay:** maintain encrypted history usage transactionally ([723943f](https://github.com/ysya/lunport/commit/723943f4a23f3659729f292af527907f818ad215))

## [2.1.0](https://github.com/ysya/lunport/compare/v2.0.0...v2.1.0) (2026-11-13)


### Features

* add Cloud SQL for PostgreSQL databases ([cf68e55](https://github.com/ysya/lunport/commit/cf68e556aae757d8b836a09ca5dc73b96d6229f8))
* add host file browser and SCP transfers ([57640ff](https://github.com/ysya/lunport/commit/57640ff5f4b6acd752d456b3cb879d7052848e58))
* add the Databases page to the library ([1ef1bfe](https://github.com/ysya/lunport/commit/1ef1bfe6b0f2baec820642d6beaa278e584a7ce3))
* add the New database dialog with Cloud SQL instance picking ([537ae2b](https://github.com/ysya/lunport/commit/537ae2b5eebf80d0805d31390aeff7fa1d42aa16))
* **databases:** choose the host a database connects through, and show its route ([7148337](https://github.com/ysya/lunport/commit/7148337d20f06a021cb167ded78db9d6439e37fa))
* **databases:** guide connection setup and access ([dc033f5](https://github.com/ysya/lunport/commit/dc033f54256ff41b591130380cdc43ad936352dc))
* **databases:** integrate Cloud SQL connections into Library ([3495a88](https://github.com/ysya/lunport/commit/3495a885590db0a6bc0747308f62622f880cb0c0))
* **databases:** integrate Cloud SQL into connections ([2f937ad](https://github.com/ysya/lunport/commit/2f937adff3fa306c92ce0ee7518d2663050e3dc3))
* **databases:** make route hosts searchable ([b71113e](https://github.com/ysya/lunport/commit/b71113e882b94c996f3dd28b904c36b41c3c51cc))
* **databases:** open the whole path at Start and show each step ([4186e0f](https://github.com/ysya/lunport/commit/4186e0f8a1956b84d5fe9bbe66ca8c56ab9e5ddd))
* **databases:** reach a private instance through an SSH session to the route host ([013d863](https://github.com/ysya/lunport/commit/013d863b3905eacdb29567e4ad5e368c43824a5f))
* **databases:** reach private-IP Cloud SQL through a library host, and add database MCP tools ([45c8b2b](https://github.com/ysya/lunport/commit/45c8b2b048a4bf2f9c96cf3f4946e3e6a6707c1c))
* **databases:** read the private IP and dial Cloud SQL at an address ([e44ab3f](https://github.com/ysya/lunport/commit/e44ab3f50c7759e7a5d66ac56a3ab9213387a1e3))
* **databases:** show and request the route host's grant beside the database's ([5e740dc](https://github.com/ysya/lunport/commit/5e740dccbe9e2ee16282d6ffd0e53c24569c86ee))
* **hosts:** browse nested groups in the index ([57a7c1a](https://github.com/ysya/lunport/commit/57a7c1acd8851e534ec78865cdfe5d3834052042))
* **hosts:** move group and tag browsing into Hosts page ([cea1cfa](https://github.com/ysya/lunport/commit/cea1cfa78a2c3af0c0af012015e9b14850d8c58b))
* **hosts:** organize collections in Hosts ([9424503](https://github.com/ysya/lunport/commit/9424503a65eab2acc2e3f032197ff8146e472eb3))
* **hosts:** show group ancestry in breadcrumbs ([f4c2b17](https://github.com/ysya/lunport/commit/f4c2b173ac3dbb85963ef5fa24681ad7a499504b))
* **hosts:** unify collection browsing and route search ([0cad9f2](https://github.com/ysya/lunport/commit/0cad9f2dd44de04c78488788d1dfdaf7f08d1966))
* mark a prod row whose writes are on ([7aff1b5](https://github.com/ysya/lunport/commit/7aff1b583566bc2d1e8744467b400b958a9da410))
* **mcp:** add database tools ([4646590](https://github.com/ysya/lunport/commit/4646590a4bd950588f98085d5a46e0bfa7a8182d))
* **mcp:** add one-shot sudo execution ([de18b27](https://github.com/ysya/lunport/commit/de18b27e5b1577d345701d7deaa39cbca5691da0))
* **mcp:** add SCP transfers with configurable file limit ([329f013](https://github.com/ysya/lunport/commit/329f013f78e243aa91792e4f6162ff11d62a119b))
* **mcp:** show database requests in approval windows and AI activity ([27c89fc](https://github.com/ysya/lunport/commit/27c89fc3b7caec58e58643eea542c23426c30cda))
* read and request a saved database's grant from the page ([30a57b0](https://github.com/ysya/lunport/commit/30a57b0fc45426059822203d8cd5390e4a33b288))
* reveal and rotate database port passwords ([b3a817d](https://github.com/ysya/lunport/commit/b3a817d1fa8b89e89bb34f9e06c093beec5f8728))
* serve Cloud SQL databases on a password-protected local port ([5edd383](https://github.com/ysya/lunport/commit/5edd383a089fa8538ce6f701e48f4429515a03a6))
* show connection details and the write lock for databases ([9a5d06a](https://github.com/ysya/lunport/commit/9a5d06a889ceac08a725cd9994b309241fa1f9f9))
* **sync:** let a saved database reach Cloud SQL through a library host ([52965e7](https://github.com/ysya/lunport/commit/52965e7167587fa589de411932b2c2238300977c))
* **terminal:** allow skipping close confirmation ([d78a183](https://github.com/ysya/lunport/commit/d78a18387987a33015d6f1a78adcc38d18230db5))
* **terminal:** allow skipping close confirmation ([0149d00](https://github.com/ysya/lunport/commit/0149d0026865ece377a1879390e3e235884c058c))
* unlock prod writes on the local port with Touch ID ([84dd105](https://github.com/ysya/lunport/commit/84dd1053d2176279346eb8317bdad85d76cea6f0))


### Bug Fixes

* ask before discarding database changes ([0b9ef09](https://github.com/ysya/lunport/commit/0b9ef091a4179e435c7d16805ecf65a9d68a3c75))
* ask before stopping a database with open connections ([1769435](https://github.com/ysya/lunport/commit/1769435b90759d8f55d1bacce3b0232e56b96ac1))
* count cancel requests against a port's connections ([024ddf6](https://github.com/ysya/lunport/commit/024ddf6f0cea567d125a3c468990d3758304d9b2))
* **databases:** keep a dial's own reason over an earlier forward error ([313e6a1](https://github.com/ysya/lunport/commit/313e6a10995535ceddf798ff814c6dcc987fd7ca))
* **databases:** keep the TLS reason of a failed dial through a host ([6755b99](https://github.com/ysya/lunport/commit/6755b99e9b8efbd8cec10e6282c39a447a29bd0d))
* **databases:** let connections that waited behind a failed open take its failure ([8623aea](https://github.com/ysya/lunport/commit/8623aeae2f43dfe54add44f1e460f4322cbeb25f))
* **databases:** name the AI client in the server-key window of its start ([59d0538](https://github.com/ysya/lunport/commit/59d05382ea2cdf5f99b169db635348d5726f0fa5))
* **databases:** never give a database's apps the forward's tunnel wording ([0c3e94c](https://github.com/ysya/lunport/commit/0c3e94c65082d46daa0b935b9a0a5f092b7c6a0d))
* **databases:** read a Cloud SQL certificate's end from the certificate ([b844bc3](https://github.com/ysya/lunport/commit/b844bc383219a775c854839a97d1d2cbbcd0c0b1))
* **databases:** read a Cloud SQL certificate's end from the certificate ([be7108c](https://github.com/ysya/lunport/commit/be7108cbbace94e6814def196dbcaba2458f5eb7))
* **databases:** reveal selected details on narrow layouts ([8df65a3](https://github.com/ysya/lunport/commit/8df65a357882b936df4e084c65287764592c2e34))
* draw the Writes on pill as the destructive badge with a steady countdown ([47977ab](https://github.com/ysya/lunport/commit/47977abe278bc9b259a5fea9d190a2c33efb8854))
* drop a database's certificate when its Google account changes ([0244dc1](https://github.com/ysya/lunport/commit/0244dc10fec9359d0becb11de5f8c2c3ef243b12))
* drop a stopped database's password and certificate ([980ad94](https://github.com/ysya/lunport/commit/980ad94005d792b3482857b9199bbff98d38e086))
* end a grant's span at the asked length when its own overflows the clock ([e85e452](https://github.com/ysya/lunport/commit/e85e4526320f193f27a73d7b58020832dffc0c39))
* end the writable window by the earlier of wall and monotonic time ([e549638](https://github.com/ysya/lunport/commit/e549638cd015189d88d0d4646d4cc13f07469a8d))
* fetch a new certificate after Cloud SQL refuses a sign-in ([c5ddba3](https://github.com/ysya/lunport/commit/c5ddba354c2b7a840ffbf8ac638d8e6b3b0e02d1))
* give a running port the password the page reveals ([32a990f](https://github.com/ysya/lunport/commit/32a990f7235cecc250990bcd36254b176155e0eb))
* give each opening of the database dialog an editor of its own ([d5a4ec9](https://github.com/ysya/lunport/commit/d5a4ec9b52497127faac0389e29cadcea8600732))
* **hosts:** remove redundant group order menu ([575b6cf](https://github.com/ysya/lunport/commit/575b6cf9eadb9b488ac2f415e8902fc8b4e1ed06))
* keep a late or failed connection from replacing newer material ([9674f9e](https://github.com/ysya/lunport/commit/9674f9e1c247ae9485c819cd4d5baec5d56e63ca))
* keep Cloud SQL connections alive across idle networks ([b7311f7](https://github.com/ysya/lunport/commit/b7311f7165d86394f85f5281d4acc873ec7e5b5f))
* keep Stop reachable when a running database loses its saved port ([ab9b676](https://github.com/ysya/lunport/commit/ab9b6761bbbbb36cd788a834deb43928db56bc06))
* keep text-reordering characters out of database names in sentences ([678bb9e](https://github.com/ysya/lunport/commit/678bb9ef0853e3cc51245d73c9e6e27ae600e9dd))
* let an answer reach the app before a writable connection closes ([d673b4a](https://github.com/ysya/lunport/commit/d673b4a56bb6a6cc26e8e6d45b36856bcebf8c2e))
* let other apps connect to a new database by default ([ccca94b](https://github.com/ysya/lunport/commit/ccca94b588374731a8df4d5fed60b99ea48957c9))
* lock a running database's new connections when it becomes prod elsewhere ([b8f5368](https://github.com/ysya/lunport/commit/b8f5368787dfc1c54287eaaf2e06c277c194cc6a))
* make a new database's environment an explicit choice ([ac665e3](https://github.com/ysya/lunport/commit/ac665e3d124e39a87ae529d9f333815a5d6da30f))
* **mcp:** show activity of a database on its public IP without a host ([fe07b6c](https://github.com/ysya/lunport/commit/fe07b6c7a03719170519054128d019058daa17ba))
* **mcp:** show where a proposed database is stored as the library stores it ([27b4e28](https://github.com/ysya/lunport/commit/27b4e2802745d13ed1a63210ba4cd24291b0aa92))
* name the lock button and the connection details for assistive technology ([45d0dd0](https://github.com/ysya/lunport/commit/45d0dd0f8b937271ae04268b2cfc5da0c7e721e7))
* name the Start, Stop and Retry buttons by their database ([d7d552c](https://github.com/ysya/lunport/commit/d7d552c82aa77cf9aa70364206ba827dceda11ab))
* never show a stale connection name when switching to the name ([9585eb4](https://github.com/ysya/lunport/commit/9585eb4f0f787e948ca5f2b2c80a2c0ab7e7b085))
* never show more than fifteen minutes of writes left ([25f4586](https://github.com/ysya/lunport/commit/25f4586518fef78fc4427bf50630b29a6639a581))
* offer Request grant only when no grant is active ([cd20525](https://github.com/ysya/lunport/commit/cd205255cea4d0640b582c706d4274f2ccd3f3fd))
* raise the open-file limit for the database ports ([7d4a125](https://github.com/ysya/lunport/commit/7d4a12585ceb4dcbcffac254abc706479c3a66c6))
* refuse a database port another program already listens on ([84c189a](https://github.com/ysya/lunport/commit/84c189a36f1ed7f062251398a736c051087d33e7))
* refuse a default database that is only spaces ([37e6409](https://github.com/ysya/lunport/commit/37e6409fbd36caddc9b320177becf2c197e64724))
* refuse an instance that is not PostgreSQL or is in another region ([a05c075](https://github.com/ysya/lunport/commit/a05c0759d1b87c7a3e5eebeb0a9f6a3793ac7cb7))
* remind to clear the clipboard after copying a port password ([af5d7ac](https://github.com/ysya/lunport/commit/af5d7acdbd70db22e303f44788b4b59de95d8414))
* say to start a database first only while it is stopped or failed ([181bf72](https://github.com/ysya/lunport/commit/181bf72531d2afd556dc6e47f54a312dcff4cd9e))
* say why a database could not move into the library in its own words ([bd99db2](https://github.com/ysya/lunport/commit/bd99db2c85b09c006ad4f3e872d62f3b0d57ac28))
* send no server name to an instance without a DNS name ([deaa887](https://github.com/ysya/lunport/commit/deaa8876019e748fdf7fec41cb12bf2d55790bb4))
* **settings:** say that Auto-log starts tunnels and databases without review ([837f104](https://github.com/ysya/lunport/commit/837f104e096cc0d01dbda15f0c188cfd5f661a35))
* start the lock button's name with the words it shows ([55c7e18](https://github.com/ysya/lunport/commit/55c7e182a25c5077172ff9d9e6751ac9dabfce0b))
* **sync:** carry a database's route host through an adoption ([528da7e](https://github.com/ysya/lunport/commit/528da7ec77768a46dc0bab5e7249ca8edd1e91f4))
* tell apps a connection failure apart from a refused sign-in ([a68b4f8](https://github.com/ysya/lunport/commit/a68b4f8230861b6f343442d86a754487ba64916e))
* **terminal:** batch output acknowledgements and restore light palettes ([7f97621](https://github.com/ysya/lunport/commit/7f97621c90eb627a4a7f727ded1d62f2dac3def3))
* **terminal:** batch output acknowledgements and restore light palettes ([634e757](https://github.com/ysya/lunport/commit/634e7573603e764ba69298de34fae07f42a63191))
* unlock writes only on the port the person was asked about ([efc678a](https://github.com/ysya/lunport/commit/efc678ade9086782f129a2df63f8141fb5e48cf6))
* wait for typing to pause before asking Google about a project ([bdde365](https://github.com/ysya/lunport/commit/bdde365ff6f5df5d31c7edfef14d1683d8eac156))


### Performance Improvements

* **ci:** reuse release cache for signed macOS bundle ([7e70cdd](https://github.com/ysya/lunport/commit/7e70cdd67b5dbcfd10d01ad4676023252ddabd99))
* **ci:** skip profile builds for unrelated Rust changes ([e68ef4a](https://github.com/ysya/lunport/commit/e68ef4a24d8a526e3751976c0d748683943c2448))
* **ci:** skip redundant profile and archived builds ([5616c70](https://github.com/ysya/lunport/commit/5616c70c5511f5fc6ba0cef1af842a27ab47e482))

## [2.0.0](https://github.com/ysya/lunport/compare/v1.14.4...v2.0.0) (2026-11-10)

Lunport 2.0 gives Lunport its own identity, adds the AI activity page and lets AI clients work with tunnels.

### Updating from 1.x

- The first start after this update moves your data, saved passwords, settings, login item and the MCP settings Lunport set up for Claude Desktop, Claude Code and Codex, so there is nothing to set up again. If an earlier Lunport, or an AI tool's earlier MCP adapter, is still running, Lunport waits and asks you to quit it first; nothing moves until it can move completely.
- macOS: saved passwords move without prompts. A few older items may need your permission once; Lunport lists them and lets you allow them now or later. macOS may also ask again for Automation and Local Network access.
- Restart Claude Desktop, Claude Code and Codex after updating. The MCP server is now named `lunport`, so Claude Code and Codex ask again to approve its tools.
- Cursor and VS Code: add Lunport again from Settings → AI access. Set up again any MCP configuration you exported for other tools.
- The command-line program is now `lunport`, for example `lunport connect web-1`. Update scripts that call the earlier command.
- Windows: the update replaces the earlier installation in place and keeps one entry in Installed apps. If the earlier program was in use during the update, its file is removed by the next update.
- Updates are now checked at lunport.ysya.dev first, with GitHub as the fallback.
- Please do not go back to a 1.x version after updating: it would open with an empty library, because your data has moved.

### What's new

- **AI activity**: a new Library page below Tunnels lists what AI clients asked Lunport to do through its tools (commands, tunnels, host and route changes, server key checks), newest first and grouped by day. Each entry shows the result (Succeeded, Failed, Not run or Error), the AI client, how the request was reviewed and when it finished. A refusal or an unanswered window is never counted as an error. Search and filter by AI client, host, action or result. Lunport keeps the latest 1,000 AI entries on this computer, and Settings → AI access → Activity shows the latest one with **Open AI activity**.
- **Tunnels for AI clients**: `list_tunnels`, `create_tunnel`, `update_tunnel`, `delete_tunnel`, `start_tunnel` and `stop_tunnel` work on tunnels through hosts the AI client is allowed to use. Saving, changing and deleting a tunnel always ask you, in Auto-log too. Starting follows Ask or Auto-log as `ssh_exec` does, and stopping never asks. A tunnel an AI client started stops when AI access to its host ends.
- **Lunport's windows for AI requests**: Auto-log only skips the per-command review. In both modes, an AI request that needs you (a password, key passphrase or 2FA, a server key Lunport has not verified, a changed server key, or a Privileged Access Manager grant) opens the same window a connection of yours would, instead of failing. Each window names the AI client that asked.
- **Server keys**: when `ssh_exec` or `start_tunnel` reaches a server whose key this device has not verified, Lunport shows the key before any login, and the call continues after **Trust this key**. A key that differs from the one saved in your library, for example by another device, is shown as a changed key with the saved fingerprint and date, in terminals, AI requests and **Verify server fingerprint**.
- **Legacy workspace retired**: the OpenSSH (Legacy) workspace is gone. If Lunport still opened one, it now opens on **Your existing workspace**: choose **Preview migration** to copy the hosts and keys you still use into the library. The original files stay where they are.
- **Preferences transfer**: Settings → Preferences transfer now imports a preferences file that Lunport exported. Earlier versions refused it as coming from a newer Lunport.


### ⚠ BREAKING CHANGES

* the command-line program is now `lunport` (for example `lunport connect`) and the MCP server is named `lunport`, so Claude Code and Codex ask again to approve its tools, and Cursor and VS Code need Lunport added again. Going back to a 1.x version after updating starts with an empty library.

### Features

* AI activity page ([c061e44](https://github.com/ysya/lunport/commit/c061e440058b4fc3137c7b0447c42981eed33639))
* **mcp:** ask in Lunport's windows instead of failing in Auto-log ([e031d35](https://github.com/ysya/lunport/commit/e031d35b915cfabda2ed289142293a3157d22b94))
* **mcp:** ask the trust window for a server key the AI meets first ([76dfd16](https://github.com/ysya/lunport/commit/76dfd1694bbae459c6bc41334af03960d6137b34))
* **mcp:** manage tunnels through MCP tools ([0879fc0](https://github.com/ysya/lunport/commit/0879fc097fb2e3053f5e90959795537c8c3adeea))
* **mcp:** record AI review and stop, keep 1,000 AI entries apart ([30bfa79](https://github.com/ysya/lunport/commit/30bfa7917bc62b266c97d2b97398bcf13ba703ba))
* **mcp:** record proposal and tunnel decisions apart from errors ([abd9ee2](https://github.com/ysya/lunport/commit/abd9ee26d7cf04011e2b5aa10a4df160ca006e01))
* **mcp:** record when ssh_exec started and why it stopped ([4e9a2e9](https://github.com/ysya/lunport/commit/4e9a2e99c049d075436a0c6d9648f2b5b703dc71))
* move to the dev.ysya.lunport identity ([8c0115f](https://github.com/ysya/lunport/commit/8c0115fe71724f0f4b4e212e6c6e58bea92540e0))
* **ui:** add AI activity result wording and query ([4995bc6](https://github.com/ysya/lunport/commit/4995bc6620f0da2a64642209b9128489039f8fba))
* **ui:** add the AI activity page to the Library ([0a8d1a7](https://github.com/ysya/lunport/commit/0a8d1a7016e75238aa774eeb1b8efe9226594211))
* **ui:** summarize AI activity in Settings and document the page ([0375937](https://github.com/ysya/lunport/commit/03759374dcea1e46bd7e38ab9d21aabb6885d699))


### Bug Fixes

* **mcp:** name hosts by their alias in update, route and server key entries ([d6abe3a](https://github.com/ysya/lunport/commit/d6abe3a0c03098285a744ed6ac283497e9c0f861))
* **mcp:** record a tunnel still connecting when start_tunnel answers as tunnel_starting ([9b0ce24](https://github.com/ysya/lunport/commit/9b0ce240cdee84e602f9e76c9bf773e44efdd42b))
* **session:** give the requests that shared a grant question the person's answer ([c4d1d70](https://github.com/ysya/lunport/commit/c4d1d70330dcb6ba5d5e275aed006150be431094))
* **session:** warn when a server key differs from another device's saved key ([be28b89](https://github.com/ysya/lunport/commit/be28b897eb7ec338df405c12ad3e93244800d3f9))
* **settings:** import settings exported by this version ([52e3af4](https://github.com/ysya/lunport/commit/52e3af478e7998d42901da628a99e189387d87e2))
* **ui:** show still-connecting tunnels and commands canceled after they ran as they happened ([3e98254](https://github.com/ysya/lunport/commit/3e98254b58ea80af94f0f99149a93321caaa0fe9))

## [1.14.4](https://github.com/ysya/lunport/compare/v1.14.3...v1.14.4) (2026-11-07)


### Bug Fixes

* **mcp:** audit policy-denied requests as denied, not canceled ([ecf1a2f](https://github.com/ysya/lunport/commit/ecf1a2f7d4dcb43f9ba93aa0b70093f9989f0566))
* **ssh:** recognize the MLDSA44-Ed25519 default identity list ([02ae37d](https://github.com/ysya/lunport/commit/02ae37d36a9ee2e89bede718bfe8426d520e85d4))

## [1.14.3](https://github.com/ysya/lunport/compare/v1.14.2...v1.14.3) (2026-11-07)


### Bug Fixes

* **mcp:** allow native credential authorization in Auto-log ([#105](https://github.com/ysya/lunport/issues/105)) ([d402e91](https://github.com/ysya/lunport/commit/d402e919888eb47fb1763b16c057f4c39a73e227))
* **terminal:** keep Vim visible after scrollback ([#104](https://github.com/ysya/lunport/issues/104)) ([655682e](https://github.com/ysya/lunport/commit/655682ebedf5a56b908e4358cc86ed8041a87e73))

## [1.14.2](https://github.com/ysya/lunport/compare/v1.14.1...v1.14.2) (2026-11-01)


### Bug Fixes

* restore MCP Auto-log with synced passwords and improve Google Cloud Access ([445a79e](https://github.com/ysya/lunport/commit/445a79eb9ebb758e047364c9cb234cb71515fd7b))

## [1.14.1](https://github.com/ysya/lunport/compare/v1.14.0...v1.14.1) (2026-10-28)


### Bug Fixes

* Expired PAM grants now show **Expired** and enable **Request grant** automatically in Access, host details and tunnel hints. ([#100](https://github.com/ysya/lunport/pull/100))
* PAM status refreshes when the window becomes visible again; grant request results also update as time passes.

## [1.14.0](https://github.com/ysya/lunport/compare/v1.13.0...v1.14.0) (2026-10-27)


### Features

* Settings now fills the window, with category search and Back navigation. Returning preserves the workspace and terminal sessions; unapplied SSH configuration drafts still require confirmation. ([#98](https://github.com/ysya/lunport/pull/98))
* Recent and Needs attention move into the host page title menu. A compact alert count appears only when hosts need attention.
* AI activity shows readable results, command summaries and compact timestamps. Expand Details for full timestamps, IDs, exit information and requester attribution. Permission to run alone never indicates command success.

## [1.13.0](https://github.com/ysya/lunport/compare/v1.12.1...v1.13.0) (2026-10-27)


### Features

* Cloud section with gcloud account actions and standalone PAM access ([#96](https://github.com/ysya/lunport/issues/96)) ([55b63b4](https://github.com/ysya/lunport/commit/55b63b4224f90d285232f36e6b4c3664a640b123))
* Connect via in the host editor, synced IAP routes, and grant status for hosts and tunnels ([#93](https://github.com/ysya/lunport/issues/93)) ([f33b292](https://github.com/ysya/lunport/commit/f33b292c007c590e659e1aae557681cac52edcad))
* keep both devices' changes in a Catalog conflict ([#94](https://github.com/ysya/lunport/issues/94)) ([3b6d756](https://github.com/ysya/lunport/commit/3b6d7567af803bc8ef0b8b69d342635da0f2177b))


### Bug Fixes

* **gcp:** accept the bare host id in the PAM status and request commands ([adf108b](https://github.com/ysya/lunport/commit/adf108b0aa9fcbecb0831ca62304848dcab09a75))
* **gcp:** accept the bare host id in the PAM status and request commands ([6bfea97](https://github.com/ysya/lunport/commit/6bfea97e6576793aa4b6c199ef348f524a0d247c))

## [1.12.1](https://github.com/ysya/lunport/compare/v1.12.0...v1.12.1) (2026-10-25)


### Bug Fixes

* **mcp:** route every tool the records server lists through the MCP adapter ([e4ac060](https://github.com/ysya/lunport/commit/e4ac060d900e866c76fcfea4e36ff8584552f125))
* **mcp:** route update_host, set_transport and remove_transport through the MCP adapter ([e47771c](https://github.com/ysya/lunport/commit/e47771c8209c2c79293467d5eeca3012c7088597))

## [1.12.0](https://github.com/ysya/lunport/compare/v1.11.4...v1.12.0) (2026-10-25)


### Features

* **gcp:** add OS Login profile and PAM grant clients ([83d1471](https://github.com/ysya/lunport/commit/83d1471e2f1884f0cf2449e87207eeffcc37b715))
* **gcp:** add the IAP relay v4 frame codec and URL builder ([154de55](https://github.com/ysya/lunport/commit/154de5540ba10b117b66a1f096cf45f50f834a1e))
* **gcp:** create and read PAM grants through Google's client library ([dafd307](https://github.com/ysya/lunport/commit/dafd307436832db1312fe6578d9c24538a2e817c))
* **gcp:** open IAP TCP-forwarding tunnels over WebSocket with reconnects ([e006c8f](https://github.com/ysya/lunport/commit/e006c8f08abff4a7dcf9e31d117b06eeb0094dbc))
* **gcp:** plug Lunport's gcloud credentials into Google's Rust client library ([ff30710](https://github.com/ysya/lunport/commit/ff30710e49758033588ad27f65ca8a4c1323b262))
* **gcp:** read Google user credentials from gcloud's files and refresh access tokens ([848c9e6](https://github.com/ysya/lunport/commit/848c9e6513d3b3868b08786e65b3906dcfd9bc60))
* **mcp:** a proposal says what kind of change it is, and the window says so ([197c5fb](https://github.com/ysya/lunport/commit/197c5fbb3bace80269b3ce5fbfe6838aaf4c3b7e))
* **mcp:** set_transport and remove_transport propose a host's IAP transport for consent ([22b921e](https://github.com/ysya/lunport/commit/22b921e640b22e82595d3f1bead1d02e118ce1a2))
* **mcp:** the host view the AI reads carries the host's transport ([6fb7602](https://github.com/ysya/lunport/commit/6fb76029719b56e14da8b0a6389fb9219c16c256))
* **mcp:** update_host proposes a host change for the person's consent ([b086e96](https://github.com/ysya/lunport/commit/b086e96910f0e6c38586edf5a1e207a97db323f8))
* PAM grant requests, AI edits with consent, and the in-app terminal as everyone's default ([179d6ee](https://github.com/ysya/lunport/commit/179d6ee9adc20ea88e3bb60cb82b78ca698b4dfb))
* **records:** remember a transport's grant duration and last justification ([6b0d167](https://github.com/ysya/lunport/commit/6b0d167aa398cac18828e93011cedb09be512445))
* **records:** save and delete host transports from the app ([fe2f9c1](https://github.com/ysya/lunport/commit/fe2f9c18f86c10d8626e04112fd8c7aed9cd3877))
* **records:** store a device-local transport record per host ([f78e307](https://github.com/ysya/lunport/commit/f78e30790d34176088e0308c2ca795bd6a668762))
* **session:** a Request-a-grant question of its own, shown by Lunport's window ([2376610](https://github.com/ysya/lunport/commit/237661004f1fea67320866c9cbb3bd5aa2a1993f))
* **session:** ask once for a PAM grant, request it, and wait for IAP to see it ([9549a20](https://github.com/ysya/lunport/commit/9549a207f26b8d34366f5af92d34ce05797d88c0))
* **session:** resolve IAP transports, OS Login users and PAM grants before connecting ([f8cdff2](https://github.com/ysya/lunport/commit/f8cdff214e85054d1d5b4899451be8c427c78f52))
* **session:** say when IAP may not see a fresh PAM grant yet ([6c75d7b](https://github.com/ysya/lunport/commit/6c75d7bad0f1a6c43bb7d393bbb84d7606fb3935))
* **session:** the directory reports a missing PAM grant and can request one ([4ec9012](https://github.com/ysya/lunport/commit/4ec90129f47ce53b60f5f9a120cb8f8f4e2f3250))
* **ssh:** connect a hop through a Google Cloud IAP tunnel ([f50b250](https://github.com/ysya/lunport/commit/f50b2504736faab7f119e9c897901de7a105ec69))
* **ui:** choose a Google Cloud IAP transport in the host editor ([4d76b6b](https://github.com/ysya/lunport/commit/4d76b6bd6f2a637816565036408af7e7f005dd5b))
* **ui:** move Google Cloud IAP transports to their own Library panel ([61b0bab](https://github.com/ysya/lunport/commit/61b0babca1834db08e4c22ef6024258c39186b16))
* **ui:** show a transport's PAM grant and request one from the Google Cloud panel ([42f8e57](https://github.com/ysya/lunport/commit/42f8e576d8265af72f39ec2bc3e8072c923ca55a))


### Bug Fixes

* **gcp:** bound the library's PAM calls, share one client, and refuse what the broker would ([89a280f](https://github.com/ysya/lunport/commit/89a280f80f5f5bf66fde9dbe46940eadac6412dd))
* **gcp:** make the IAP tunnel safe over TLS and under load ([df452bc](https://github.com/ysya/lunport/commit/df452bc7189492bd46b0be7d7fc00f15f90753ee))
* **gcp:** read every page of the PAM grant search ([82c5d00](https://github.com/ysya/lunport/commit/82c5d0052c8edbd39e37fe2992ebfbe5c1b9634d))
* **mcp:** no Route row for an address change, and no transport edit of a host that needs review ([e26eaf9](https://github.com/ysya/lunport/commit/e26eaf95ff9fe32b581518ff7bb26e17f5e386d1))
* **records:** keep staying hosts' transports on leave; directory-safe accounts ([e2304ae](https://github.com/ysya/lunport/commit/e2304ae83261167f5ebdc0d5fda12092f95c70b6))
* **session:** one sentence for the recent-grant note, and fresher grants ([252f62c](https://github.com/ysya/lunport/commit/252f62c64d0d79438b2459cf4cdd1fed4fecb159))
* **settings:** Lunport's own terminal is everyone's terminal, once ([fbbd238](https://github.com/ysya/lunport/commit/fbbd238d1cc17218fa9a07fe1c4495c804bee2f8))
* **sync:** raise the state version when a saved candidate carries transports ([635b9c4](https://github.com/ysya/lunport/commit/635b9c46d17c5e41715c44bcfc355273d93fd067))
* **ui:** drag the window from the session tab strip in the title bar ([297f7dc](https://github.com/ysya/lunport/commit/297f7dcc93a2dfffac6fc0d908dafdcb5e51e36b))
* **ui:** give the Google Cloud panel the workspace's page frame ([16bd837](https://github.com/ysya/lunport/commit/16bd837e267c6e656dcdbe0a5f9dfe320c9ac589))
* **ui:** give the Request-a-grant form a taller authentication window ([6eb2f50](https://github.com/ysya/lunport/commit/6eb2f5024a545b6bbe65213baeb52f7b54d9cc1d))
* **ui:** save the OS Login username as the connection uses it ([6795eb5](https://github.com/ysya/lunport/commit/6795eb5f9d8b6de3628d9a8e132c63981c47febc))

## [1.11.4](https://github.com/ysya/lunport/compare/v1.11.3...v1.11.4) (2026-10-23)

### Upgrade notes

* The former chain API at `/legacy/v1/*` is retired and returns 404. Older desktop clients must update. Unmigrated server chain data is no longer available through Lunport; original local files are retained for explicit import into a new central account library. ([#85](https://github.com/ysya/lunport/pull/85))
* Deploy the security gateway and private core together. Remove the unused `CHAIN` and `CORE` bindings from the public gateway while retaining the historical `ChainStore` namespace on the private core. Keep all central account namespaces and the security floor intact. ([#85](https://github.com/ysya/lunport/pull/85))


### Bug Fixes

* **sync:** check central API health directly ([6c975d6](https://github.com/ysya/lunport/commit/6c975d6f7e0872636b7b6667d1f1cac49556330d))
* **sync:** enforce persisted security floor ([582447e](https://github.com/ysya/lunport/commit/582447e26e642b38af0eeda76d2cefc558dbaa76))

## [1.11.3](https://github.com/ysya/lunport/compare/v1.11.2...v1.11.3) (2026-10-23)


### Bug Fixes

* accept unchanged reused key material in sync history ([21db40b](https://github.com/ysya/lunport/commit/21db40b648be4ad9976d11b027438fd193fa3544))
* keep updates available when workspace fails ([ef56c4b](https://github.com/ysya/lunport/commit/ef56c4b833d5382bdee9c57bf64ad7a173fa6df0))
* recover updates and unblock central sync history ([96c85fc](https://github.com/ysya/lunport/commit/96c85fc98a00b33b55fa95710cca8299653b9f54))

## [1.11.2](https://github.com/ysya/lunport/compare/v1.11.1...v1.11.2) (2026-10-23)


### Bug Fixes

* preserve passkey issuer across v1 route migration ([ad961cc](https://github.com/ysya/lunport/commit/ad961cc584096e2c0f0300d664f383e9b1a44edf))
* preserve passkey issuer across v1 route migration ([0c91055](https://github.com/ysya/lunport/commit/0c910558d325d812f95a5cd3bae527f47ef6995a))

## [1.11.1](https://github.com/ysya/lunport/compare/v1.11.0...v1.11.1) (2026-10-23)


### Bug Fixes

* **ci:** probe relocated legacy relay path ([c8ce499](https://github.com/ysya/lunport/commit/c8ce499c551ec2b0e87ad10fd71a4f17cb7b65e0))
* **sync:** isolate security authority and use v1 account routes ([0d4fb25](https://github.com/ysya/lunport/commit/0d4fb259d0756abdc8709f7fda2b772c27e56292))
* **sync:** isolate security authority and use v1 account routes ([9ab4b84](https://github.com/ysya/lunport/commit/9ab4b84bc6e2949a703766cc5cf2b5648e722fc4))
* **sync:** keep combined relay legacy only ([1cc9885](https://github.com/ysya/lunport/commit/1cc9885255501aa3301cadbc35d3c5481ccf466e))

## [1.11.0](https://github.com/ysya/lunport/compare/v1.10.4...v1.11.0) (2026-10-22)

### Features

* Saved SSH passwords now join end-to-end encrypted library sync, including changes, removal and offline retries. Passwords stay bound to each host's connection identity and remain excluded from host exports and MCP responses. ([#75](https://github.com/ysya/lunport/pull/75))

### Bug Fixes

* Show request and completion times, including seconds and the local time zone, in AI access activity. ([#76](https://github.com/ysya/lunport/pull/76))

### Upgrade notes

* Update both the independent security service and private core before using SSH password sync, and update all participating desktop clients. Cloudflare Workers and Docker Compose are supported; retain existing bindings, namespaces and persistent volumes.
* Previously saved SSH passwords without a host identity binding must be saved again once. Separately stored SSH key passphrases remain local. Existing account and library data are retained.

## [1.10.4](https://github.com/ysya/lunport/compare/v1.10.3...v1.10.4) (2026-10-21)


### Bug Fixes

* **import:** preserve Groups in host settings exports ([#72](https://github.com/ysya/lunport/issues/72)) ([fdbc45c](https://github.com/ysya/lunport/commit/fdbc45c6582c4f3046795f174adefca263254632))
* recover sync in one library and streamline MCP access ([#74](https://github.com/ysya/lunport/issues/74)) ([ccc0adc](https://github.com/ysya/lunport/commit/ccc0adc9c6515ce52da95c66c839dcce52c519ca))
* **sync:** remove obsolete manual device pairing UI ([#71](https://github.com/ysya/lunport/issues/71)) ([f62c738](https://github.com/ysya/lunport/commit/f62c738b7ea0eb2075ff29f74cfb46cb7e6862c2))

## [1.10.3](https://github.com/ysya/lunport/compare/v1.10.2...v1.10.3) (2026-10-21)

Fix Windows failing after **Unlock and sync** when structured state exceeds Credential Manager’s 2,560-byte limit. Large local values now use current-user Windows DPAPI with a small OS-protected descriptor that pins the current ciphertext. Legacy small credentials, noninteractive operation and interrupted-write recovery remain supported. Accounts, local hosts, SSH keys and sync passwords are preserved; no server reset is required.


### Bug Fixes

* **windows:** protect large credentials with DPAPI and pinned storage ([#69](https://github.com/ysya/lunport/issues/69)) ([f7d89a6](https://github.com/ysya/lunport/commit/f7d89a6dfe8fe228f238012620c2a38969fda64a))

## [1.10.2](https://github.com/ysya/lunport/compare/v1.10.1...v1.10.2) (2026-10-21)

Fix **Unlock and sync** rejecting a new device with “The account changed” despite a correct sync password. Pending-device overviews omit the private Vault catalog; unlock and offline recovery now verify the authenticated encrypted history before admission. Existing accounts, sync passwords and local data are retained.


### Bug Fixes

* **sync:** unlock pending devices without a private vault catalog ([#67](https://github.com/ysya/lunport/issues/67)) ([8afe347](https://github.com/ysya/lunport/commit/8afe347d3b6b32d5b3cea7775beaa53d849f5712))

## [1.10.1](https://github.com/ysya/lunport/compare/v1.10.0...v1.10.1) (2026-10-21)

Export saved host settings offline from **All hosts → More library actions → Export host settings…**. Choose **Export previous workspace hosts…** when changing the account server left your old hosts in the original workspace. Import the resulting `lunport-hosts.json` on another device, review the hosts, then assign SSH keys.

Connection settings, resolved Group defaults, jump-host relationships, tags and notes are retained. SSH private keys, old key bindings, fingerprint approvals, imported commands and account authority are excluded. The original workspaces remain in place.


### Bug Fixes

* export and recover cached host settings ([#61](https://github.com/ysya/lunport/issues/61)) ([976083b](https://github.com/ysya/lunport/commit/976083bd40ed8ea1db5e040c6c93b996bd3a86ca))

## [1.10.0](https://github.com/ysya/lunport/compare/v1.9.0...v1.10.0) (2026-10-21)

Create an account on your own server using an email as its name and a Passkey. Email is unverified and cannot recover the account; no SMTP or verification message is required. The sync unlock password stays in the app.

Returning sign-ins stay bound to their library account, and a failed local retry no longer blocks fresh sign-in. To start over with a different account on the same server, sign out and choose **Account and device settings → Start with a new account and restart**. Cloudflare and Docker use the same flow.


### Features

* **auth:** use email account names and fix Passkey sign-in ([604cbe2](https://github.com/ysya/lunport/commit/604cbe2014cfb64cb7758f2550192edb1554bc01))

## [1.9.0](https://github.com/ysya/lunport/compare/v1.8.0...v1.9.0) (2026-10-21)

Sign in with Passkey, then set a sync unlock password in Lunport on your first device. Enter the same password once on each new device to start automatic encrypted sync of hosts, Groups, tunnels and managed SSH keys. Local use remains available without an account.

Update both self-hosted server components before using automatic sync. This release supports fresh encrypted-library setup; existing Vaults without a sync-password envelope are not upgraded automatically.


### Features

* **sync:** automatic encrypted sync after Passkey sign-in and password unlock ([#63](https://github.com/ysya/lunport/issues/63)) ([fce6122](https://github.com/ysya/lunport/commit/fce6122f6c50f62cebf0f31d0818af52e6c21612))


### Bug Fixes

* inset sync page and separate macOS branding from controls ([#62](https://github.com/ysya/lunport/issues/62)) ([8e1740f](https://github.com/ysya/lunport/commit/8e1740f1c3b6d263669dc2e1e2235d9f438e5ec4))


### Performance Improvements

* reduce native test latency without reducing coverage ([#59](https://github.com/ysya/lunport/issues/59)) ([e93304c](https://github.com/ysya/lunport/commit/e93304c051087c06a3108addb77d86848d6456c9))

## [1.8.0](https://github.com/ysya/lunport/compare/v1.7.1...v1.8.0) (2026-10-20)

The sync server starts blank: enter the HTTPS URL of your own deployed service. Local use remains available without an account. The client now uses central Passkey account sync; old sync-code setup and per-key sync controls have been removed.

Changing an existing server requires an explicit restart and opens a new empty local workspace. It does not carry old accounts, keys or sync history into the new service. Original files remain on disk; use SSH-config import to populate the new library.

Keys now offer deletion, including explicit forced deletion when hosts or Groups reference a key. Windows native authentication/key dropdown options now use the selected theme colors.


### Features

* use self-hosted central sync and editable server settings ([#57](https://github.com/ysya/lunport/issues/57)) ([68bd3d0](https://github.com/ysya/lunport/commit/68bd3d07db66cf952986b230a91cb7287cff39e5))


### Bug Fixes

* add reviewed SSH key deletion and forced removal ([#56](https://github.com/ysya/lunport/issues/56)) ([c28af68](https://github.com/ysya/lunport/commit/c28af68e24e707a7b18439e30dc6c12600100155))

## [1.7.1](https://github.com/ysya/lunport/compare/v1.7.0...v1.7.1) (2026-10-20)

Automatic encrypted key sync uses one whole-library setup. Open Keys → Set up automatic sync, sign in with Passkey, finish Vault/device setup and approve the complete library review. Managed SSH private keys, including later imports and generated keys, then sync automatically to approved devices. Per-key sync switches and private-key download steps have been removed.

The reviewed migration retains existing hosts, private-key sources and history, and preserves host/key relationships. Updating does not reset your library. Local SSH and key management remain available without signing in.

SSH key errors now distinguish missing private material, unreadable OpenSSH data, identity mismatch, passphrase metadata mismatch and an outdated encrypted account copy. This improves diagnosis; it does not bypass validation or claim to repair data that is genuinely missing.

To test on two devices, update both to 1.7.1, enable complete library sync on the first, sign into the same account on the second, approve its pairing and complete its library merge. Reconnect to an existing host after sync completes.

Device adoption now avoids replaying the same verified history at every local publication check. This reduces repeated work before writing the completed library on slower devices, while retaining the existing request/time bounds and live authorization and source-file checks.


### Bug Fixes

* **keys:** unify automatic account sync and report vault failures ([#54](https://github.com/ysya/lunport/issues/54)) ([022e78d](https://github.com/ysya/lunport/commit/022e78d940c97314a7fbcc3b02f520010d7c1f09))

## [1.7.0](https://github.com/ysya/lunport/compare/v1.6.0...v1.7.0) (2026-10-20)

Use hosts, keys and SSH locally without an account. Passkey sign-in and encrypted multi-device sync are optional.


### Features

* duplicate hosts and clarify terminal key recovery ([#53](https://github.com/ysya/lunport/issues/53)) ([9b16d26](https://github.com/ysya/lunport/commit/9b16d260ddea87dabf411f71dc28cc14fbafa345))
* integrate in-app SSH terminals with wterm and Ghostty ([#44](https://github.com/ysya/lunport/issues/44)) ([4dea911](https://github.com/ysya/lunport/commit/4dea9112ae4827b2571af3b2d46777308cf504e6))
* reconnect embedded SSH sessions without losing output ([#51](https://github.com/ysya/lunport/issues/51)) ([7f5e0b6](https://github.com/ysya/lunport/commit/7f5e0b6f352b1df8c0ba3c08de705e16d7f5401c))
* **ssh:** add synced port-forwarding rules and tunnel management ([#49](https://github.com/ysya/lunport/issues/49)) ([051cccd](https://github.com/ysya/lunport/commit/051cccd4928840f51d1a42f7d0b508244c5c5991))
* **sync:** enable Passkey accounts and encrypted multi-device sync ([#52](https://github.com/ysya/lunport/issues/52)) ([a2010ad](https://github.com/ysya/lunport/commit/a2010ad1892e5b9e1063f2d581fecb8de47522df))


### Bug Fixes

* **app:** preserve macOS rename integrations and simplify MCP setup ([#48](https://github.com/ysya/lunport/issues/48)) ([7c61b60](https://github.com/ysya/lunport/commit/7c61b60cea7f02b4b8fd2844409c7d8a8e889375))
* keep authorization prompts on the workspace display ([#50](https://github.com/ysya/lunport/issues/50)) ([572f0ae](https://github.com/ysya/lunport/commit/572f0aee9d539527bfd669080eea62c02a2e535e))
* **ui:** simplify the in-app terminal workspace ([#47](https://github.com/ysya/lunport/issues/47)) ([380a18f](https://github.com/ysya/lunport/commit/380a18f93739854f6b959b592aa93a4833747204))
* use public release downloads in updater manifests ([#46](https://github.com/ysya/lunport/issues/46)) ([ec07d52](https://github.com/ysya/lunport/commit/ec07d524713deb38cce0622f2a8b8ba54f6615eb))

## [1.6.0](https://github.com/ysya/lunport/compare/v1.5.0...v1.6.0) (2026-10-18)

Single-click a host card to select it, double-click or press Enter to connect, and use the right-hand pencil to edit. The saved-host editor now slides in from the right without changing the catalog layout. Click outside to close it; unsaved changes still require a Keep editing or Discard changes choice. Connection details, port checks and server identity management remain in the host's context menu.

CI now selects checks by changed area, avoids repeating full suites after merge, and runs the normal Windows tray smoke test once. Repeated native baseline comparisons remain available as a manual workflow.

macOS retains the same fixed credential helper introduced in 1.5.0. When upgrading from an older version, existing protected items may each need one initial Always Allow for Lunport Credential Helper; subsequent ordinary app updates preserve that helper.


### Features

* select host cards, double-click to connect and edit from the right ([#41](https://github.com/ysya/lunport/issues/41)) ([6e92613](https://github.com/ysya/lunport/commit/6e9261319a5a27ce04ed5ad91f57b01b925a58c8))

## [1.5.0](https://github.com/ysya/lunport/compare/v1.4.0...v1.5.0) (2026-10-17)

SSH password questions now appear in Lunport. Host Details can save, replace or remove a password in this device's system credential store. One-time answers are not saved automatically, and saved passwords are not included in library sync or exports.

Host and Key Vault details open as an overlay, preserving the collection's width and scroll position. Narrow windows keep the catalog in place, and the inspector supports resizing, keyboard focus and Escape behavior.

macOS protected credentials now use a fixed **Lunport Credential Helper** that ordinary App updates retain. The helper authenticates Lunport before accessing credentials, and Lunport verifies the helper before sending an account or password. A missing or damaged helper is restored from the signed App.

### First macOS upgrade

Each existing protected Keychain item may ask for authorization once when it is first used by **Lunport Credential Helper**. Choose **Always Allow** to retain that helper's permission. Existing passwords, keys and library data do not need to be recreated. A deliberate helper update or changed Keychain policy may still require authorization. Builds retain the project signing certificate and are not Apple-notarized.


### Features

* complete SSH password entry, stable inspectors and persistent Keychain access ([4360e4c](https://github.com/ysya/lunport/commit/4360e4c1bc56e3f9a9513dbf4eaf784cdb5ee0ec))

## [1.4.0](https://github.com/ysya/lunport/compare/v1.3.0...v1.4.0) (2026-10-17)

Host cards now use two compact, equal-height lines: the host name, then SSH and its effective username. Short warnings stay aligned; address, port and further details are available in the hint and Host Details. Quick-connect actions appear on hover, focus or selection. Import hosts and New group are available from the menu beside New host.

Choose Lunport, Nord, Dracula, Catppuccin, Tokyo Night or Solarized in **Settings → Appearance**. Each palette supports System, Light and Dark mode, previews immediately and remembers your choice on this device. Sidebar, cards, dialogs and status colors use the same palette. Existing preferences retain the original Lunport palette, and external terminals keep their own themes. Theme sources and licenses are included in Appearance → Theme credits.



### Features

* **ui:** simplify host cards and add selectable color themes ([#36](https://github.com/ysya/lunport/issues/36)) ([71e55dd](https://github.com/ysya/lunport/commit/71e55dd18a5ad0cc184d39517a8cd29e53859e79))

## [1.3.0](https://github.com/ysya/lunport/compare/v1.2.0...v1.3.0) (2026-10-17)

Arrange Groups by dragging, using the row menu, or pressing Alt/Option + Up/Down. Ordering syncs across devices and can be reset to name sorting. Existing 1.2.0 clients continue syncing and display Groups by name.

Manage saved server identities and the local OpenSSH known_hosts file from **Settings → Connections → Known hosts**, or open the manager from host details. Host details also offer **Check port**, a manual TCP reachability check with latency and a three-second deadline.

The first local state upgrade saves the exact previous state in `sync-state-v<version>-<sha256>.backup.json`. Restoring an older app binary requires restoring that backup. Existing macOS project signing and updater identities remain unchanged.


### Features

* **library:** sync group order and manage known hosts ([2a0726a](https://github.com/ysya/lunport/commit/2a0726a36fe220a8c93dba50361c7e1b6c45527a))
* **library:** sync group order and manage server identities ([be5bdaa](https://github.com/ysya/lunport/commit/be5bdaa06e6eba832b0e0ee4b61335015df7ef4f))

## [1.2.0](https://github.com/ysya/lunport/compare/v1.1.0...v1.2.0) (2026-10-17)

macOS now uses a fixed project signing identity. When upgrading from an older unsigned build, existing Keychain items may ask for authorization once; choose **Always Allow** to retain that permission across later updates. This is a project certificate, not Apple Developer ID or notarization.

Find **Sync** and **Settings** in the upper-right toolbar, **Import hosts** beside **New host**, and **Rename** in SSH key details.


### Features

* **keys:** rename SSH keys from key details ([30f692d](https://github.com/ysya/lunport/commit/30f692d361b2fb13e2a47381765d9761ac240ac9))


### Bug Fixes

* **macos:** preserve Keychain authorization across updates ([d8cc0cc](https://github.com/ysya/lunport/commit/d8cc0cc5505a6b59336c2cc97ae7356159fc2aae))
* **ui:** reserve the full left column for library navigation ([ee75511](https://github.com/ysya/lunport/commit/ee75511c2cf71a4777830d89a73d4c05577df5f7))

## [1.1.0](https://github.com/ysya/lunport/compare/v1.0.0...v1.1.0) (2026-10-16)


Lunport is the new name for SSHelter, with a simple Folded L mark, consistent About and Settings branding, and refreshed product documentation. Existing hosts, keys, sync data, credentials and command-line integrations retain their established identities. Windows runtime ownership is repaired to prevent intermittent native cleanup crashes.

### Features

* complete Lunport About and product documentation ([e977a03](https://github.com/ysya/lunport/commit/e977a03317a90a5203e00bc572bb61f4207348ef))
* rebrand app as Lunport with Folded L icons ([e83e658](https://github.com/ysya/lunport/commit/e83e6580e05fdc56e8425d10959c49791529dbf6))


### Bug Fixes

* **windows:** prevent concurrent runtime handle ownership races ([d54853a](https://github.com/ysya/lunport/commit/d54853a08cf0a07d6c450ccc25db393b4e1712dc))

## [1.0.0](https://github.com/ysya/sshelter/compare/v0.16.0...v1.0.0) (2026-10-16)


### Features

* **cli-helper:** add sshelter-cli.exe, the console program Windows terminals run to reach sshelter.exe ([a887d86](https://github.com/ysya/sshelter/commit/a887d86a96385336e836a42c62967121ab6ff9fa))
* **cli:** add sshelter connect: start SSHelter if needed, relay the terminal, follow its size and signals ([f38d471](https://github.com/ysya/sshelter/commit/f38d47116938104570475446b6d4bd208a6762f1))
* **cli:** add the terminal modes and the client side of a session for sshelter connect ([109dc87](https://github.com/ysya/sshelter/commit/109dc87f82e1748978fe6e9dc413a00a8d5fb7b3))
* **cli:** add the Windows console's modes and restores, tested on every platform ([6c74337](https://github.com/ysya/sshelter/commit/6c74337c29400fd15cf7a46a15e6a669d016786f))
* **cli:** run sshelter connect on Windows ([5257fcb](https://github.com/ysya/sshelter/commit/5257fcbe3afd977cf3df442b0a3ea5bf608a3e6b))
* **cli:** serve the console of the process as cli::terminal on Windows ([22b58cc](https://github.com/ysya/sshelter/commit/22b58cc0b1431010c72f2575ba69fe999ff31ada))
* **config:** point a host at one key by replacing its IdentityFile lines ([724d1a7](https://github.com/ysya/sshelter/commit/724d1a71ccaaec4f25fb3534088ca2e798be12f3))
* **connect:** connect on Windows through sshelter connect, by the console helper when it is installed ([6b83e7b](https://github.com/ysya/sshelter/commit/6b83e7be57e2b086f42a70062c55a6ee6d230580))
* **connect:** open sshelter connect from Connect, the palette and the tray, and drop the password autofill and the one-shot key channel ([21701e1](https://github.com/ysya/sshelter/commit/21701e1f9f9919dce31204fa5fba7e4f4353e56d))
* **hosts:** pick a key in SSHelter for IdentityFile and say SSHelter must run ([5726a8b](https://github.com/ysya/sshelter/commit/5726a8b2165e1b99a301f5cddcfed31ab23e7eb6))
* **import:** add resumable local file publication ([5bbdbe5](https://github.com/ysya/sshelter/commit/5bbdbe5ecfef1a99dcab9e49f1dc54021e5ae02b))
* **keychain:** add a host for a key from its detail ([e2356a6](https://github.com/ysya/sshelter/commit/e2356a6520ba42fa8b4e30326f8684d3f0081bf7))
* **keychain:** add a pasted key or a key file to SSHelter, moving or keeping the file ([ffc38dc](https://github.com/ysya/sshelter/commit/ffc38dc6925688afec3be56820a0c30a7181b2ef))
* **keychain:** add New key and Generate key, and remove Generate a key file ([c339b9e](https://github.com/ysya/sshelter/commit/c339b9e1b720a8f60b955f1d2d661a13dc95c949))
* **keychain:** add the Keychain's state, model and hooks ([f8d7c9b](https://github.com/ysya/sshelter/commit/f8d7c9be27eda69b3316d7e8a8a9631a4c81dd01))
* **keychain:** export a key to a host and point the host at it ([71106f4](https://github.com/ysya/sshelter/commit/71106f46be2f92b648013447268ee3d705074ca4))
* **keychain:** generate Ed25519, RSA and ECDSA keys straight into SSHelter ([d783791](https://github.com/ysya/sshelter/commit/d78379113af0a9e928c5df29dbc06cbce269d6f7))
* **keychain:** list keys that are only on this computer and say why a file can't move ([d7f1689](https://github.com/ysya/sshelter/commit/d7f16893d9bb80ee3af50e7397cfb6e133bdd03a))
* **keychain:** put the Keychain in the sidebar and remove the old Keys dialog ([284ba1f](https://github.com/ysya/sshelter/commit/284ba1f80e1e806cc8c859c3a1328727ccbeb11b))
* **keychain:** show a key's detail with its actions, and export a private key ([fc6da85](https://github.com/ysya/sshelter/commit/fc6da8537c7abcac731628f772402223b0aada7b))
* **keychain:** show keys only on this computer, when keys were made, and their passphrase ([9f79aab](https://github.com/ysya/sshelter/commit/9f79aabef4974f7b74c7b6216534d4e7d4bd65f9))
* **keys:** deploy public keys to records hosts ([f292b46](https://github.com/ysya/sshelter/commit/f292b462db23d190d7f7a4bf52fd18d782d3965a))
* **keys:** import Records private keys from selected files ([3efe604](https://github.com/ysya/sshelter/commit/3efe6046fe78750e137bd57e20854ccfee3d505a))
* **keys:** journal local and synced key material ([ed0e236](https://github.com/ysya/sshelter/commit/ed0e23629e929e6957c23f31e2ddcceab4ea748c))
* **keys:** list the hosts that use each key file and suggest Windows' OpenSSH for git ([0352633](https://github.com/ysya/sshelter/commit/0352633a6216c555d8ac8796e14b3b1923538c86))
* **mcp:** execute records commands through the session broker ([66acc1c](https://github.com/ysya/sshelter/commit/66acc1cde84fbbc888438ce7de4a2d3bbed0eb93))
* **profile:** add development destination checks ([9b31c65](https://github.com/ysya/sshelter/commit/9b31c65aaf7ccb3995569f1f050a1c95bf2c6959))
* **profile:** define development profile names and paths ([06de553](https://github.com/ysya/sshelter/commit/06de553b1f25d84a643f10bc973aca103aa7b567))
* **profile:** isolate development storage and runtime integrations ([0d269aa](https://github.com/ysya/sshelter/commit/0d269aae95fb06b5e685e587c095eb38db472847))
* promote the unified SSH workspace to 1.0 ([5247798](https://github.com/ysya/sshelter/commit/5247798db7fa20795ecdfbba6625a670225cfba7))
* **records:** add account leave and code rotation controls ([44dc0a8](https://github.com/ysya/sshelter/commit/44dc0a835e7ad9251dd58d0c9572cd1e6d6d2d38))
* **records:** add collection workspace and first-launch recovery ([7b96d83](https://github.com/ysya/sshelter/commit/7b96d837de685956881bf2cc869021e28c24f7fd))
* **records:** add explicit migration preview and recovery ([63701f8](https://github.com/ysya/sshelter/commit/63701f81a561e652bc07aa8268d5c21465313164))
* **records:** add isolated record workspace UI ([ef50a18](https://github.com/ysya/sshelter/commit/ef50a18170c3659e343978c2b25d8ea69780e394))
* **records:** add nested groups and inherited settings ([2b8ef00](https://github.com/ysya/sshelter/commit/2b8ef00f69938c1e902a768d0865bb21c514e2bf))
* **records:** unify hosts into one synced library ([76c8250](https://github.com/ysya/sshelter/commit/76c8250c23a96b73cee7022e3ae7c583ffac87b4))
* **session:** add the broker's host directory interface, a fake for its tests, and the pin store ([2f92145](https://github.com/ysya/sshelter/commit/2f92145e1afc45cd250cd898c4adc72c520d0cc6))
* **session:** add the frames and messages of the local IPC protocol ([27d876e](https://github.com/ysya/sshelter/commit/27d876ef3c60c6496ec112208f8853205a2be382))
* **session:** add the temporary directory over today's ssh_config hosts, vault keys and a pin file ([8d284b2](https://github.com/ysya/sshelter/commit/8d284b2911128bf4f3f0c0bb1479e77a746ff57b))
* **session:** confirm host keys in a window of their own ([e66120f](https://github.com/ysya/sshelter/commit/e66120f8d6e31874ff6bed000b7ae2c435971716))
* **session:** connect through host key confirmations, typed passwords and a changed key type ([950c9b6](https://github.com/ysya/sshelter/commit/950c9b652e7767b2a69195aea9eb24bb99115009))
* **session:** give the engine the broker's host key policy and an auth source over the vault, the keychain and the session's owner ([43de03b](https://github.com/ysya/sshelter/commit/43de03bc451d3a200ce7fd9164601e3131ac4bd4))
* **session:** relay a shell to its client and say how it ended ([7920b56](https://github.com/ysya/sshelter/commit/7920b567d34730df441594b05e5a144d80e58a0c))
* **session:** say how long the app waits in end_all on quit, and what a shell still being opened gets ([fce8e3f](https://github.com/ysya/sshelter/commit/fce8e3fa7d2c14b72a2864a658c3bc97fd432ff4))
* **session:** serve sessions to clients over the local IPC socket ([7a15c77](https://github.com/ysya/sshelter/commit/7a15c7776aeb42d68df462fbf56ad1f2c054ca45))
* **session:** serve the broker on a named pipe on Windows ([4d6fa45](https://github.com/ysya/sshelter/commit/4d6fa4554edf17e0a31a550a583631f3a7b56ba1))
* **session:** start the broker with the app, keep the app running while sessions are open, end them when it quits ([da5bf0a](https://github.com/ysya/sshelter/commit/da5bf0ab607a7cc3699d9f5667e48f0f2230217b))
* **ssh:** add the bounded shell output queue and the queued shell ([07bcf02](https://github.com/ysya/sshelter/commit/07bcf020d1b0018dd51b380a27a05303a833ef65))
* **ssh:** add the engine interface: types, errors and traits ([9e9c33e](https://github.com/ysya/sshelter/commit/9e9c33e7b0df422ac2a04a5bb748a2ce2a7f80bd))
* **ssh:** connect through jump hosts and keep the real cause of a chain's end ([d30a4fe](https://github.com/ysya/sshelter/commit/d30a4fe05880029515dc5e2287009eeceeb94de0))
* **ssh:** connect, check host keys and log in with vault keys through russh ([723c6b7](https://github.com/ysya/sshelter/commit/723c6b7f1d6f0a4e6428069164bcffd36e968e42))
* **ssh:** resolve and pin hosts through record snapshots ([59beff4](https://github.com/ysya/sshelter/commit/59beff4636ab1e5fbc16bc48cde48a957845bea3))
* **ssh:** run commands and PTY shells over an established connection ([ce0a2ab](https://github.com/ysya/sshelter/commit/ce0a2ab756bfe57fc00390a5bee25270252a70a1))
* **ssh:** tell the broker when a password could still get in, pass on the server's banner, and say why a shell was refused ([bfcd511](https://github.com/ysya/sshelter/commit/bfcd51188a7140a0786fc0b7bfd683b14b0a1e60))
* **sync:** activate typed record account transport ([93bba75](https://github.com/ysya/sshelter/commit/93bba75c46545ef3e2ed77f1c3e7b2aeae66d28d))
* **sync:** add bounded read-only import sources ([2f59b8c](https://github.com/ysya/sshelter/commit/2f59b8c27174951f926f219cde5ebe92499e52c5))
* **sync:** add immutable v3 record repository ([24a3561](https://github.com/ysya/sshelter/commit/24a35610c32aaa38e24f654ca49c9552fa9fbe4c))
* **sync:** add pure typed record transport merge ([3a6775f](https://github.com/ysya/sshelter/commit/3a6775f454f794fcc3ddb9aeedfcffa54cb9dd29))
* **sync:** add resumable legacy account migration ([72c32ba](https://github.com/ysya/sshelter/commit/72c32ba01e1eddc411edbdc7b12fd8c76c96f1a7))
* **sync:** add resumable record leave and rotation ([09e0a42](https://github.com/ysya/sshelter/commit/09e0a423d10d71ca3265f62d3332d5f4f8288c89))
* **sync:** add typed host and keyslot record primitives ([094b2b6](https://github.com/ysya/sshelter/commit/094b2b618fc1cb0f0fd727c92090b9b36d74a427))
* **sync:** define passive v3 state and legacy decoding ([39fd852](https://github.com/ysya/sshelter/commit/39fd85240334982b8892ac9ad55bf1aefa27d32a))
* **sync:** derive stable migration host ids ([8774bfb](https://github.com/ysya/sshelter/commit/8774bfb3242100f9cb90f6e737f1dc2adcd7a2f5))
* **sync:** land synced keys in SSHelter's vault, with a file only when the vault can't be used ([96b5d0e](https://github.com/ysya/sshelter/commit/96b5d0ebcc783a1761bf0a3064a909fbe3b621ce))
* **sync:** mark keys still kept as files and move them all into the vault ([333b32c](https://github.com/ysya/sshelter/commit/333b32cfc8f5320c81ff30e380569f0ae321c635))
* **sync:** offer keys in SSHelter's vault in the Sync key dialog ([9dd510a](https://github.com/ysya/sshelter/commit/9dd510a6984f5267273ca99ba9bf59a238425337))
* **sync:** persist active record candidates before publication ([7c17156](https://github.com/ysya/sshelter/commit/7c171568f3c42e47978afacbc8696736674e797b))
* **sync:** preview static SSH hosts without side effects ([7736cac](https://github.com/ysya/sshelter/commit/7736cacc33c24a468d223eac53a4d248917fcbe2))
* **sync:** put picked and synced keys into the vault and keep the key a vault slot had ([f189761](https://github.com/ysya/sshelter/commit/f189761b31c59fc93db73383a0a4caf425f55945))
* **sync:** wire isolated record workspace and native lifecycle ([2e26433](https://github.com/ysya/sshelter/commit/2e26433ef79cd1df64f3927f80aaf2b82a758727))
* **tray:** add stable record quick-connect ([27ea7b0](https://github.com/ysya/sshelter/commit/27ea7b03af2794ebe2b0bf82d61881db38f361f4))
* **ui:** add group browsing and settings inheritance ([f071333](https://github.com/ysya/sshelter/commit/f071333f8889f690e455c277e775e717937d588a))
* **ui:** add records MCP approval and authentication flows ([246bd56](https://github.com/ysya/sshelter/commit/246bd5677094fca25da3631878673ec3eafa38b9))
* **ui:** center the workspace on browsing and quick connect ([dd77dce](https://github.com/ysya/sshelter/commit/dd77dceeb871852a931f8023304cdcbb9122bb82))
* **ui:** make connection details width adjustable ([8688e72](https://github.com/ysya/sshelter/commit/8688e729b2588f977cbda4b3ff90ff1a7abd63ba))
* **ui:** organize settings and unify legacy surfaces ([e739770](https://github.com/ysya/sshelter/commit/e739770955c8a37e040198da1b04e8600a80a749))
* **ui:** unify library workflows and motion ([eed6881](https://github.com/ysya/sshelter/commit/eed6881db0aab51420bb45b16247df58dcd7e221))
* **vault:** add bounded read-only vault snapshots ([c78caea](https://github.com/ysya/sshelter/commit/c78caea26f331287b22f4f038c032f9aa1b486ea))
* **vault:** export a private key to a file the user picks, optionally with a passphrase ([4ff1f68](https://github.com/ysya/sshelter/commit/4ff1f68e2cd5709d55b60740ba0bc91c52134d45))
* **vault:** keep a replaced key as a retired entry instead of dropping it ([e483825](https://github.com/ysya/sshelter/commit/e483825652286f000a27537e28d3876ebe1c6a57))
* **workspace:** add reviewed sync and MCP connection setup ([c336f97](https://github.com/ysya/sshelter/commit/c336f97610e6ba7d583e930c1145558704350083))


### Bug Fixes

* **agent:** keep spawned processes from holding the agent's sockets ([c4c701e](https://github.com/ysya/sshelter/commit/c4c701ed4ca44a6f870e41b8f0bd5e0d88db17ff))
* **agent:** refresh the agent config right after a host's IdentityFile changes ([5b5192d](https://github.com/ysya/sshelter/commit/5b5192d95013941a6b38a8481ec0ac23464554f6))
* **cli-helper:** put the console's four settings back once sshelter.exe has ended, also when the installer killed it ([fa2a128](https://github.com/ysya/sshelter/commit/fa2a12879fe61707321ca30f4caaf8fdb90fe698))
* **cli:** catch SIGQUIT so Ctrl-backslash at a hidden prompt cannot kill the program with echo off ([4e3cbe4](https://github.com/ysya/sshelter/commit/4e3cbe4292b8d89cf41970fb51db6ac14d12f434))
* **cli:** clear IUCLC in raw mode on Linux, and test every flag raw mode touches ([5f44e73](https://github.com/ysya/sshelter/commit/5f44e73b942d1baf581e6c24c4d7d3ce72b659dd))
* **cli:** compile the argument conversion on Unix only, where its callers are ([2c72565](https://github.com/ysya/sshelter/commit/2c725650bbab9b28a06bf03db9c49ad2fc30dabb))
* **cli:** do not start a session whose signals cannot be taken over ([0507bef](https://github.com/ysya/sshelter/commit/0507bef09c16fc1b4c26e4d9c693ab1d01aa2342))
* **cli:** drop typeahead the stdin thread already queued when a question flushes the terminal ([30a7543](https://github.com/ysya/sshelter/commit/30a75433b0c9047a93b188c26bb5570ec5d2165c))
* **cli:** end a question's read at a change to cooked mode that keeps what was typed ([6103d3c](https://github.com/ysya/sshelter/commit/6103d3c8fd750aea0cc34b47767e77314275906c))
* **cli:** end a question's read when the session ends under it, and drop what a wake leaves ([8aff312](https://github.com/ysya/sshelter/commit/8aff3124a1b5a41e9eb9585c335397f81666eaf7))
* **cli:** end the line of a question before the reason of an end, and make a second question or opened over a question safe ([c4a0ecb](https://github.com/ysya/sshelter/commit/c4a0ecb813b595b8d4aaf10cf2d9b4f70d7364cf))
* **cli:** end the program from a watchdog when its loop does not, and stop reading a terminal that hung up ([3a8f741](https://github.com/ysya/sshelter/commit/3a8f741b841be6facf27ee74c13cdd34e58fa42b))
* **cli:** end the program when one of its own threads panics ([b856387](https://github.com/ysya/sshelter/commit/b8563879bfdb3fc4a11948cd87529c407565ff56))
* **cli:** end the session with a sentence when the broker sends a message the CLI cannot read ([a3edb87](https://github.com/ysya/sshelter/commit/a3edb872ae453104bd50b17a550a5c6acbdc3807))
* **cli:** give the Windows console xterm's line endings in raw mode only ([4c9c348](https://github.com/ysya/sshelter/commit/4c9c348a64aec239b7e3053eadc6400f7beb86ca))
* **cli:** hide what is typed at the pause, and pause only for a failure the person did not cause ([a028cb6](https://github.com/ysya/sshelter/commit/a028cb6fe514d605d2444cdc65c4d7cef4ee587c))
* **cli:** hide what is typed at the pause, and pause only for a failure the person did not cause ([7c8bfe6](https://github.com/ysya/sshelter/commit/7c8bfe63423b206e215662f1f668089a1ca28f1e))
* **cli:** keep the console marked changed when a failed take-over cannot put its output mode back ([e54269e](https://github.com/ysya/sshelter/commit/e54269e957d25aa4a5a35172125c86644a47fb24))
* **cli:** keep the reason of a connect that fails before the shell opens on screen until Enter ([800625e](https://github.com/ysya/sshelter/commit/800625e7048163b7adb12d8510f3bbd5556529a9))
* **cli:** keep the reason of a connect that fails before the shell opens on screen until Enter ([6d95825](https://github.com/ysya/sshelter/commit/6d95825613d29a4fdb5b5d57d08a6cff4c8886fb))
* **cli:** keep typed secrets out of Debug output and unwiped buffers ([5572d34](https://github.com/ysya/sshelter/commit/5572d349722f3551b4eac229e58c5cc641264ca8))
* **cli:** leave the line break after a hidden answer to the Windows console ([bc9bb8b](https://github.com/ysya/sshelter/commit/bc9bb8b6ad655d5f0980b0aa03020052d030e61e))
* **cli:** let a signal end the wait for a slow terminal at an end the session came to ([805c5ce](https://github.com/ysya/sshelter/commit/805c5cef2c019c4671473028ca2c89a8c569e86d))
* **cli:** look for a terminal before reaching or starting SSHelter ([ffa9737](https://github.com/ysya/sshelter/commit/ffa97370ba09c2c4dc1a14b670c81e151bca6ab3))
* **cli:** print every text the broker wrote through the CLI's own sanitiser ([49a11f9](https://github.com/ysya/sshelter/commit/49a11f9811f4f000bd3de723717fe4a7c1ebdfd5))
* **cli:** put the console back before a waiting control handler is let go ([97c16f2](https://github.com/ysya/sshelter/commit/97c16f2cfd5b2c38c6aa308ab44b811566933bf3))
* **cli:** put the terminal back when Ctrl-Z stops the program, and set its mode again and ask again when it continues ([1a963b3](https://github.com/ysya/sshelter/commit/1a963b3477b8c5944e9b3c907aea8941a3c71297))
* **cli:** read the program's arguments as OsStrings, so one that is not UTF-8 gets the usage ([fbb9dac](https://github.com/ysya/sshelter/commit/fbb9dac2acc088dd86fa9503632e7caeda31c4af))
* **cli:** send typeahead in frames of at most DATA_CHUNK and put the terminal back before telling the broker ([5ada932](https://github.com/ysya/sshelter/commit/5ada932d6d3b8d3e9c94d540b35cf25089f9b115))
* **cli:** show all of the shell's last output on a slow terminal before the program exits ([b1a8ffb](https://github.com/ysya/sshelter/commit/b1a8ffbbba6ee1c68bd344a488f0d92acb42e475))
* **cli:** start the reason on a line of its own when the console left a question's line open, and no blank line after Ctrl-Z ([17aca5d](https://github.com/ysya/sshelter/commit/17aca5dbbdd7fbbdd96c8a170bbca0410d3d33b3))
* **cli:** take a read of nothing for a closed terminal only when the terminal says it hung up ([26516fe](https://github.com/ysya/sshelter/commit/26516feb87cb2200feb12465f4130a93baa95842))
* **cli:** take an aborted console read for nothing, not the console gone ([9a463bf](https://github.com/ysya/sshelter/commit/9a463bf4e5c39f2e359caea55d69734d676877d9))
* **cli:** take the Windows console over only when every way out can put it back ([44e07fc](https://github.com/ysya/sshelter/commit/44e07fc9f9ebc58a36dcd8d4439e7dc9ff854a94))
* **cli:** throw away what was typed for a question when the session ends under it ([2db903a](https://github.com/ysya/sshelter/commit/2db903abf3aac2902869646b1ea17865cb8dbed7))
* **cli:** wait out a terminal write that would block instead of giving up on the terminal ([b1d5d2c](https://github.com/ysya/sshelter/commit/b1d5d2c84d976f82280cbea2ee5f06cbcaa3aa6c))
* **cli:** wipe the password of an answer after it is written ([852dbc4](https://github.com/ysya/sshelter/commit/852dbc40ac3bea3e674fb1fa569b76841ba770cc))
* **cli:** wipe typed bytes wherever the loop drops them, and read the keys without std's stdin buffer ([d43c661](https://github.com/ysya/sshelter/commit/d43c6613aae936d18e93c8a991582bb282f8b8de))
* **cli:** write to the terminal and to the broker from threads of their own, and bound the output that waits ([b53ac27](https://github.com/ysya/sshelter/commit/b53ac27a7d36e29cd7f02f85c2c64cee65d55342))
* compile connect_argv only where it is used, and stop promising the password autofill ([1e2f160](https://github.com/ysya/sshelter/commit/1e2f160998330a822ee985b0f64027418d0d957c))
* **config:** quote an IdentityFile path that has spaces ([d3298fe](https://github.com/ysya/sshelter/commit/d3298fe2498a252f5c89596bb30773ff902b5ef1))
* **config:** restore backups through managed path identities ([aba70f9](https://github.com/ysya/sshelter/commit/aba70f9933052e59bd37009289d1498dd7fee196))
* confine development legacy filesystem writers ([6232b42](https://github.com/ysya/sshelter/commit/6232b42e154ecaa3830bd7bcd7078a31f021f154))
* **connect:** run sshelter.exe itself on Windows only in a debug build, and say when a release build has no console helper ([1e587e6](https://github.com/ysya/sshelter/commit/1e587e6d99857f65d39d6cf8f4683ddc7382ce68))
* **deploy:** re-read the config after a failed IdentityFile write so the retry works ([3d59c70](https://github.com/ysya/sshelter/commit/3d59c703ad820e11a2dad987dbbd94595330b407))
* **deploy:** read the host's keys before the attach line, and offer a retry ([6f127de](https://github.com/ysya/sshelter/commit/6f127de8e9379db37571333b1d27c3bc568c51d5))
* **editor:** stop saying that ssh asks for the saved password on Windows ([f3c668d](https://github.com/ysya/sshelter/commit/f3c668de86f7d79b6aeb2ae2a0f8a70e5eefeaaf))
* **hostkey:** register the window's listener before it fetches, and ask no withdrawn question ([ecabf5d](https://github.com/ysya/sshelter/commit/ecabf5dc8be127f4aaad5d2686b5a4e3c781bfd6))
* **ipc:** connect only to a pipe the user owns ([53c8d45](https://github.com/ysya/sshelter/commit/53c8d45b56651948989f0e74a70c76d02dafc8c2))
* **keychain:** ask before New key moves a key file into SSHelter ([06377c2](https://github.com/ysya/sshelter/commit/06377c21f501e5d86aebb5845b928a2dd12addfe))
* **keychain:** check the vault's copy and the file again before a Move removes it ([387d216](https://github.com/ysya/sshelter/commit/387d216c6efabbbdba222bea02573044e4897903))
* **keychain:** don't delete a key file the loaded config can't vouch for ([6bb50d0](https://github.com/ysya/sshelter/commit/6bb50d051fbbb07ca7b0cde39f2082f7b23c9cd2))
* **keychain:** don't say a pasted key stays as a file ([a2a55dd](https://github.com/ysya/sshelter/commit/a2a55dd6c7c1ebceeca3c13ff3217378d48b9e36))
* **keychain:** keep listing this computer's keys in SSHelter without a sync account ([965a1e9](https://github.com/ysya/sshelter/commit/965a1e9fd531ad21aaee0caf2e4fd07044a91069))
* **keychain:** keep the passphrase optional in Export private key and show where a key file lives ([44b8d1a](https://github.com/ysya/sshelter/commit/44b8d1a40a16b2ee361af541168f55027efb1922))
* **keychain:** keep the user's pane when a slow New key finishes late ([e672037](https://github.com/ysya/sshelter/commit/e672037c3048032832a86f3893bcc97eff786022))
* **keychain:** keep unsaved host edits while the Keychain shows ([5643152](https://github.com/ysya/sshelter/commit/5643152c3de20f5d87ddda62988c8a281696d56b))
* **keychain:** let Delete copy remove an unused link without a sync account ([e60ffdf](https://github.com/ysya/sshelter/commit/e60ffdf5694274c071d8d545c0b98cd09d7ffc92))
* **keychain:** list keys only on this computer when the sync account's keys aren't loaded ([987a796](https://github.com/ysya/sshelter/commit/987a796f57a903fc7983f7aa61a24780c5a9e6ce))
* **keychain:** never delete a key file while something still points at it ([5d226c0](https://github.com/ysya/sshelter/commit/5d226c04f77bdce72d92a5fdd187c58245171270))
* **keychain:** point the missing key lint and the README at the Keychain ([d93df07](https://github.com/ysya/sshelter/commit/d93df07d0177bef9a0c2e72c55bd9d45bf1ec3d8))
* **keychain:** put a key lost from the vault back into its record ([d18a697](https://github.com/ysya/sshelter/commit/d18a697cbb468f8bd7b93d20ac6c73fc71e66f32))
* **keychain:** refresh slots after pointing a host at a key and share the overview mutation path ([4b8ea68](https://github.com/ysya/sshelter/commit/4b8ea686b6065dd2f6a3d3a31b103c585fa25449))
* **keychain:** refuse Move and Delete copy up front where the state can't be saved ([db9efbf](https://github.com/ysya/sshelter/commit/db9efbf1cc956100d50b9cbbfea04b53cbaa1aa5))
* **keychain:** report Move's failures even when the Keychain closes first ([2f8abf1](https://github.com/ysya/sshelter/commit/2f8abf1e1dacc898b497c8588a2663dfa8352d96))
* **keychain:** show a failed IdentityFile change with hidden characters revealed ([07642d9](https://github.com/ysya/sshelter/commit/07642d97a236497828c52800c8c2b538ada558de))
* **keychain:** show Hosts when a host is selected from anywhere ([a562ce8](https://github.com/ysya/sshelter/commit/a562ce8ca5f22babecce1fa722757d65f9bc1d9b))
* **keychain:** warn when dropped key files can't be heard ([fa65a01](https://github.com/ysya/sshelter/commit/fa65a014e7fbc72cb119dc268f88bf80f51a906d))
* **keychain:** wrap the Move confirm's path, title a failed Delete key, ignore a late Move press ([f49709c](https://github.com/ysya/sshelter/commit/f49709cfe961fa0265a0c3cd0fb9edbbfcb66034))
* **keys:** bind deployment targets and preserve CRLF keys ([85a902e](https://github.com/ysya/sshelter/commit/85a902e21bd0bb2d27efbedd6bd03bf4145c355f))
* **macos:** guard WebView startup against stalled CoreAudio ([f9ad05a](https://github.com/ysya/sshelter/commit/f9ad05afe79452f4d1deb112d06971c7b6934a48))
* **mcp:** bound the wait for mcp-spawn.lock and start without it if it can't be taken ([e867af9](https://github.com/ysya/sshelter/commit/e867af9712b8e86eed9493b1d2c80e78fe293151))
* **mcp:** bring back the window when an adapter-started SSHelter restarts ([e70f412](https://github.com/ysya/sshelter/commit/e70f412f5146441b37abc204eb6fe34a9360ab91))
* **mcp:** keep the bridge accepting after a failed accept ([edf5350](https://github.com/ysya/sshelter/commit/edf5350f5dd281d7f7c8ffa0ebffe2caccad39f9))
* **mcp:** keep the MCP host running when the AI tool ends its session ([740e2b8](https://github.com/ysya/sshelter/commit/740e2b8dbe311cde576dcdd6477d52387c0d4ed5))
* **mcp:** let a debug build run next to the installed SSHelter ([7bd24d3](https://github.com/ysya/sshelter/commit/7bd24d3e029fe41c97eb24f049d1b7ec8231cf1c))
* **mcp:** release pin waits and enforce approval deadlines ([e8b8da0](https://github.com/ysya/sshelter/commit/e8b8da06faeaa70d840a04b329015aaebd13ae8b))
* **mcp:** remove the MCP runtime file when its SSHelter exits ([415be8b](https://github.com/ysya/sshelter/commit/415be8bcd40bf9f5091593b1ba18791a2cf129fd))
* **mcp:** run one SSHelter at a time ([37ba1a9](https://github.com/ysya/sshelter/commit/37ba1a94e5c9aef93d9e87d0db67ed3fb393b573))
* **mcp:** say what to do when SSHelter doesn't answer ([a449e5f](https://github.com/ysya/sshelter/commit/a449e5fb266feadf5db13183aa1ca1f7f7d0e566))
* **mcp:** start SSHelter once when parallel calls find no bridge ([07155e0](https://github.com/ysya/sshelter/commit/07155e09ec6b2b83b6966c93b307b68c2702829d))
* **mcp:** start the MCP host in the background ([0e2ccb7](https://github.com/ysya/sshelter/commit/0e2ccb7d714be278bdec03a6d5cbe0b8f9e7d5d8))
* **paths:** reject projected children of regular files ([0d649a7](https://github.com/ysya/sshelter/commit/0d649a7c772983e3ab2dbc3395a2fa0bacab1dc8))
* **profile:** close legacy SSH isolation gaps ([f3ec385](https://github.com/ysya/sshelter/commit/f3ec3859491265f884b85f9e2d4e291404ae0642))
* **records:** add host actions and clarify sync progress ([41d730b](https://github.com/ysya/sshelter/commit/41d730b8f7f02cae0c58b1a778d77356d46facf4))
* **records:** bind group deletion to reviewed snapshot ([30c4a4c](https://github.com/ysya/sshelter/commit/30c4a4c689b86a95bb17b8cc4fae90bb3469b686))
* **records:** use authenticated key sync status ([b99ccbb](https://github.com/ysya/sshelter/commit/b99ccbba1253e4e407f336fa0b81abf12bb09e87))
* **session:** ask nothing of a client that is gone, and do not wait out the deadline of a question asked after it left ([52f56fb](https://github.com/ysya/sshelter/commit/52f56fba4cb44e0253d56d11a622335717ea972d))
* **session:** bound ssh -G with a deadline and kill the process group it started ([6b78052](https://github.com/ysya/sshelter/commit/6b78052a7cfa9e4bb03597848ea6cf185122adcd))
* **session:** build the vault key without has_passphrase, which the broker no longer has ([5f22833](https://github.com/ysya/sshelter/commit/5f22833bf7e0981dbc31423350780e2a15b685df))
* **session:** close a session's connection before its entry leaves the table ([ce3e940](https://github.com/ysya/sshelter/commit/ce3e9407b2b15107b7f7e2b04077d83b67a30e54))
* **session:** connect again with the hop's own method order after a typed password ([5223a43](https://github.com/ysya/sshelter/commit/5223a43c758843a6381e53337ed7f26439c4cab2))
* **session:** count the jump hosts of a chain, not how deeply they are nested ([eae33b1](https://github.com/ysya/sshelter/commit/eae33b1df58d7509768792c13aba6cb5c384bb87))
* **session:** count the password asked before the connect among the three a hop gets ([cde1393](https://github.com/ysya/sshelter/commit/cde139365ae54611195297f23bd2f1764e93b778))
* **session:** cut the text of an error or a disconnect to 512 characters where it is sent ([668a389](https://github.com/ysya/sshelter/commit/668a389bc4a2aa67876763c1bb07442d7fd9241d))
* **session:** date a changed host key's question from the pin it is about ([d79f744](https://github.com/ysya/sshelter/commit/d79f744a70f3d6f0d720fb3429e34ab9b20281a6))
* **session:** derive the bound on the connect's rounds from the chain and ask for a host key once per host ([4e51042](https://github.com/ysya/sshelter/commit/4e51042fffe169d95e24c1b637468352b656327f))
* **session:** do not ask the host key window about a connect whose client has gone away ([07b8a71](https://github.com/ysya/sshelter/commit/07b8a719a01824be1970a80f9ed14da38dac1287))
* **session:** do not tell a client that its session could not be started when the app is quitting ([49435d8](https://github.com/ysya/sshelter/commit/49435d80e4035fe819ce5a342a658e66a9cf0c79))
* **session:** end a connect as cancelled, and close its session, once the client has gone away ([6c6cf02](https://github.com/ysya/sshelter/commit/6c6cf024b8304c3f4855ef972b5b381249e9b9c1))
* **session:** end the connect when the person gave up a password, before any host key is asked about ([c9a4c21](https://github.com/ysya/sshelter/commit/c9a4c21a2e68ab543f063d9d06d0c5726f1a3fd1))
* **session:** forget the session and hang up even when its thread panics ([9124f9e](https://github.com/ysya/sshelter/commit/9124f9eef56ff36df3ca58eda87336470df60685))
* **session:** give a connection a time bound between hello and open_shell, not only for hello ([af0d48f](https://github.com/ysya/sshelter/commit/af0d48ff2d0f97726212b53a2bf39f653daed38e))
* **session:** give open_shell the whole bound again after hello ([e0d44d5](https://github.com/ysya/sshelter/commit/e0d44d56b8d31c88688ba7d25235ab5d3d09486f))
* **session:** honour the app ending a session, and a client leaving, before and while its shell opens ([23f55e9](https://github.com/ysya/sshelter/commit/23f55e951b5db44834049d255a34eeb14104ecc4))
* **session:** judge a host's key files by what ssh -G prints for a host that names none, not by their names ([68fd83e](https://github.com/ysya/sshelter/commit/68fd83efcaeedbeebc0698109651439b254d3ba4))
* **session:** keep connecting sessions in the broker's table so that the app sees them and tells their clients when it quits ([a5e8824](https://github.com/ysya/sshelter/commit/a5e8824619c3d37d10cf60890a00a7fbdeabfd39))
* **session:** make every text the relay frames printable in one place ([c223e59](https://github.com/ysya/sshelter/commit/c223e59905613d8a25d89c544b84b4848e93cfc7))
* **session:** make the names in the connect loop's own questions and notice printable ([a5abc82](https://github.com/ysya/sshelter/commit/a5abc82605ec18c3cb3bcb720c21711d0dd2ea05))
* **session:** make the text of a connect failure printable ([d4f054c](https://github.com/ysya/sshelter/commit/d4f054cb7266bcc3d3b3e6fd3fea72d2a3374762))
* **session:** move a decoded answer into Zeroizing where it is read, before anything can return early with it ([997a5c8](https://github.com/ysya/sshelter/commit/997a5c815864ae59880fba8cc9ff88cb74ae20a0))
* **session:** name a vault key through label in the passphrase question, and say an unreadable pin through its jump host ([a7c0ba5](https://github.com/ysya/sshelter/commit/a7c0ba5a2148c92794f7f63ebb5c11fd21c5d4dc))
* **session:** put the real (user@alias) in front of every line of a keyboard-interactive prompt ([bc8c81b](https://github.com/ysya/sshelter/commit/bc8c81bada57c8a28d3deaa247660322cbed585b))
* **session:** read a host's settings with the bounded ssh -G ([25690ca](https://github.com/ysya/sshelter/commit/25690cab31bd410792817b3a3abd8067f5ed75d6))
* **session:** read a password prompt left unanswered as abandoned authentication ([6db2b73](https://github.com/ysya/sshelter/commit/6db2b73f9c26f450f92263a7d52a072b393e2fbd))
* **session:** read the pin file's format version before the rest of it, so a newer file is not called damaged ([886da1d](https://github.com/ysya/sshelter/commit/886da1d173d7ead5ae3c4a1afd4042014268a405))
* **session:** refuse a chain that names a host twice with a sentence of its own, apart from a loop, in the ssh_config adapter and the test fake ([33ab406](https://github.com/ysya/sshelter/commit/33ab4064cad2090ee76a02d52b49f21f20f93858))
* **session:** refuse a jump that names another port or user than the saved host has, instead of resolving a variant under the same id ([7cfda05](https://github.com/ysya/sshelter/commit/7cfda05ea8aa0e32e64a7c571f80d3fa119cfc73))
* **session:** refuse a message that follows exited in the same sequence as well ([5d319a7](https://github.com/ysya/sshelter/commit/5d319a7534652d63dc5e594a19fd4abe88b5d8d9))
* **session:** replace the bidirectional controls and the line separators in text a server wrote ([152c58d](https://github.com/ysya/sshelter/commit/152c58d11d13ae005a6f207277960e4a036ec587))
* **session:** return from end_all only once every client it ended has been told ([6416e81](https://github.com/ysya/sshelter/commit/6416e811d4a502b6e1eee24bfb270a2bef503705))
* **session:** route a ProxyJump list the way OpenSSH does: only the first jump host is followed into its own jump hosts ([ad13c13](https://github.com/ysya/sshelter/commit/ad13c139aef358edc4fb224932bea45c2ce179af))
* **session:** say a lost connection as one when no shell can be opened on it, and keep the reason a clause ([6b2a325](https://github.com/ysya/sshelter/commit/6b2a325e2fd381bae3646cb1e74c544f8fb8eb08))
* **session:** say a prompt too large to send could not be shown, instead of that it was cancelled ([40aa88c](https://github.com/ysya/sshelter/commit/40aa88cb51b913a4c8ee1c8766464e056b68d979))
* **session:** say a refused or unpinnable jump host key through the jump host ([1711517](https://github.com/ysya/sshelter/commit/1711517e7f295be47894f86bf698e01b4ac3b0a4))
* **session:** send a window size to the shell under the lock that remembers it ([de163f3](https://github.com/ysya/sshelter/commit/de163f31050762ff4bc5c03c85c271e6eb0eafb7))
* **session:** show a keyboard-interactive prompt without the control characters the server put in it ([d610c78](https://github.com/ysya/sshelter/commit/d610c785982afaf4df1415b352f516fff3548c2d))
* **session:** start the broker's listener once, deciding under the status lock ([5cc1bc7](https://github.com/ysya/sshelter/commit/5cc1bc7d2f5e7af56e3830b4b294544c7433c065))
* **session:** take an ssh -G stdout that had not ended for an answer read in part, and cap what a pipe keeps ([5860056](https://github.com/ysya/sshelter/commit/58600562be3e463c65a247d7692f37a923481c42))
* **session:** tell a client whose first message cannot be used why, with the version looked at first, before closing the connection ([1152462](https://github.com/ysya/sshelter/commit/1152462c7730eccc1f2cea8c449f129ab6d09614))
* **session:** tell a client whose session could not be started that it exited, not only the error ([b4e11d0](https://github.com/ysya/sshelter/commit/b4e11d03019c9a1b7296a357446a6eef996a6081))
* **session:** treat a prompt that ran out or found nobody like a cancelled one, in the password and keyboard-interactive paths ([02c4f77](https://github.com/ysya/sshelter/commit/02c4f77c7a9c6b7584f88c77a31e31c26bf6498e))
* **session:** use the pin another connection made meanwhile instead of asking about a key never seen ([27aa8d0](https://github.com/ysya/sshelter/commit/27aa8d008230606f8ae7c3a3bf8a762c039a3ab3))
* **session:** wait the broker's QUIT_WAIT when the app quits, not a shorter time of its own ([c0a109d](https://github.com/ysya/sshelter/commit/c0a109d9cd06f68a9958f9487bb7cb5b435b613a))
* **session:** write the quit sentence and exited as one piece, and nothing after exited ([4e12ec3](https://github.com/ysya/sshelter/commit/4e12ec31217c2be924190defb8878b447f2801a5))
* **ssh:** bound every channel request and keep a shell alive past its engine ([65900bc](https://github.com/ysya/sshelter/commit/65900bcf373925e62f9e87cd328e47c34f5e5847))
* **ssh:** drop the final period of an I/O error text before it goes into a sentence ([855bf41](https://github.com/ysya/sshelter/commit/855bf415d915647320209b0367f53dcc47294d62))
* **ssh:** end a command's input so that one that reads it does not wait for the timeout ([9ddb7dc](https://github.com/ysya/sshelter/commit/9ddb7dc2f179cdf430cab4b8e157c620517d7437))
* **ssh:** end a quiet handshake or login before the keepalive interval does ([0c870d2](https://github.com/ysya/sshelter/commit/0c870d275af4a89e81be483220163f848d3be767))
* **ssh:** end a timed-out handshake for good and tell a lost login from a refused one ([8924b44](https://github.com/ysya/sshelter/commit/8924b446cbd603db16f495a9a8a561ab184d41cc))
* **ssh:** keep at most 64 KiB of a server's banner per hop ([39a42e5](https://github.com/ysya/sshelter/commit/39a42e5db929b15eeb7a5c5d2ff37af020a503b2))
* **ssh:** let a session dropped inside another runtime finish its disconnect ([1fe8142](https://github.com/ysya/sshelter/commit/1fe8142015d43d0f5b0fcb32443584b8828a5c98))
* **ssh:** merge small output chunks and announce a gap as soon as the reader catches up ([41a43f7](https://github.com/ysya/sshelter/commit/41a43f75e4f7bc247962d7a15ea4b56f84124d1d))
* **ssh:** offer the fake's RSA pin as the rsa-sha2 pair and restrict nothing for a pin the real engine cannot restrict by ([1fc30d1](https://github.com/ysya/sshelter/commit/1fc30d1a9747fdaf7d0e76744b8ca343822a9e01))
* **ssh:** preserve host trust across background sync ([995ceef](https://github.com/ysya/sshelter/commit/995ceef808925af6efe68d88a87974753bcfdb88))
* **ssh:** reject superseded fingerprint verification ([21759b7](https://github.com/ysya/sshelter/commit/21759b76801fe2be77fc196f1a651a9dfae75cd9))
* **ssh:** report a stalled write as Timeout and close the channel of a command that was not started ([7d05088](https://github.com/ysya/sshelter/commit/7d05088682dfb123a02b74077a6c0e67bec6abc8))
* **ssh:** saturate the keyboard-interactive wait derived from the connect timeout ([54f5940](https://github.com/ysya/sshelter/commit/54f59400832f3c5e5a7c7495ff850ce2eb7fa1a0))
* **ssh:** say that no login method could be tried instead of "(tried: )" ([7a55c12](https://github.com/ysya/sshelter/commit/7a55c1242b970ee0cc6deb4c311d9c429c0d0107))
* **ssh:** take the first look at a chain's end off the runtime's workers ([a9a2ffc](https://github.com/ysya/sshelter/commit/a9a2ffc2cf569ac14a1a5db7d681ef46fb12821b))
* **ssh:** tell a server with no login method from a lost connection ([931d66e](https://github.com/ysya/sshelter/commit/931d66e26e0bfdc38f4d481bf0f2188546ad701b))
* **sync:** forget a vault slot's remembered passphrase when its key changes ([ae35ab8](https://github.com/ysya/sshelter/commit/ae35ab8fa2dd4ff2bcd3f88160f317a5f700796d))
* **sync:** include libraries with retained legacy sources ([99fb2ed](https://github.com/ysya/sshelter/commit/99fb2ed7a09f0029b5417a56a7b911f4f911bbaa))
* **sync:** keep refusing U+FF9E and U+FF9F at a word start on Rust 1.99 ([31d32af](https://github.com/ysya/sshelter/commit/31d32af1ac8a5500f296d0d02e1c9522f5efbfe9))
* **sync:** keep refusing U+FF9E and U+FF9F at a word start on Rust 1.99 ([8055064](https://github.com/ysya/sshelter/commit/80550643aea632b06bf65f24a4f8de7eb249cbda))
* **sync:** keep this computer's keys maintained without a sync account ([d1e644d](https://github.com/ysya/sshelter/commit/d1e644dea46edba6eaaca184b848e5705af303ec))
* **sync:** land a reused vault key through the vault and report an unreadable vault as itself ([56e7c0d](https://github.com/ysya/sshelter/commit/56e7c0dca04b803325c266787d0e6cc7fdff0c56))
* **sync:** leave keys SSHelter's agent can't hold out of File for now and Move ([ccbfcc8](https://github.com/ysya/sshelter/commit/ccbfcc85a739100e4428662849191bfeb50189c3))
* **sync:** look after this computer's own keys at the end of every sync attempt ([f1b6a61](https://github.com/ysya/sshelter/commit/f1b6a618eaba49b88748242b8878a481dfd0cf8e))
* **sync:** move only the key slots a setup creates into SSHelter ([8094a9d](https://github.com/ysya/sshelter/commit/8094a9dfce8d4cd5483affd56a85f774b5363ee6))
* **sync:** never republish a key only on this computer to the account ([5cf2263](https://github.com/ysya/sshelter/commit/5cf226399d684d89de5e79db5b936d6348e068ab))
* **sync:** preflight development profile mutations ([6766bf1](https://github.com/ysya/sshelter/commit/6766bf13632ec5671401942aea52dde1e5d82703))
* **sync:** preflight stable key retirement destinations ([60efa85](https://github.com/ysya/sshelter/commit/60efa85bd656b2fb416098fb849f99c571c75243))
* **sync:** preserve legacy data for newer account formats ([fe55072](https://github.com/ysya/sshelter/commit/fe55072a24742fb75b47c94f41690e44c82afb96))
* **sync:** preserve relationship conflicts in v3 caches ([b4a22d5](https://github.com/ysya/sshelter/commit/b4a22d55d4b0ea623238ac8bb2fd99dca865066b))
* **sync:** preserve startup and opaque record authority ([e38a3b7](https://github.com/ysya/sshelter/commit/e38a3b760758a3573aaa22f3a0987caa01fe613d))
* **sync:** preserve typed migration compatibility gates ([a4bbe0f](https://github.com/ysya/sshelter/commit/a4bbe0f94008e6c4ee767edc923e43e9a7a978ca))
* **sync:** reject stale opaque public authority fallback ([a3dd97d](https://github.com/ysya/sshelter/commit/a3dd97dbc6543d8423ebe9ef847de73cb70b4b6c))
* **sync:** separate upload review from connection warnings ([f6bcf98](https://github.com/ysya/sshelter/commit/f6bcf98edc56f3b99591649330dc9175e7dc1464))
* **sync:** serialize legacy key material format checks ([e369d07](https://github.com/ysya/sshelter/commit/e369d073d2816f06b88892bc37d44e9db3330a1f))
* **sync:** update the agent config when a picked key falls back to a link ([096815c](https://github.com/ysya/sshelter/commit/096815c71923c5612abed8e33b1a1e903d3e5946))
* **sync:** validate effective routes before space uploads ([bcfd05d](https://github.com/ysya/sshelter/commit/bcfd05d94d1a7e54e25e8a6466709894c1b08126))
* **tray:** unminimize the window from Open SSHelter ([f402a55](https://github.com/ysya/sshelter/commit/f402a55fa763bf3077212368c7ff47eba7f3a255))
* **ui:** clarify server identity confirmation ([07e669a](https://github.com/ysya/sshelter/commit/07e669a7682b4550d006e9e3ee6e1523502be424))
* **ui:** preserve pane preferences and bound submenus ([ba4ede6](https://github.com/ysya/sshelter/commit/ba4ede60ce4ab59aaa91935034febdf95ec3bd67))
* **ui:** preserve reviewed group deletion and repair previews ([a3ce927](https://github.com/ysya/sshelter/commit/a3ce927276769d544e1e2ca749730e572a4d44bc))
* **ui:** restore records settings and improve host workflows ([68a3605](https://github.com/ysya/sshelter/commit/68a3605b41d6690bd4981cc5f82bc717432077f5))
* **ui:** say plainly that ssh still asks for the saved password on Windows ([6f47115](https://github.com/ysya/sshelter/commit/6f47115c3ebda3587c234d56484bb9c0defd20d6))
* **ui:** size popup menus to their content ([95f59a9](https://github.com/ysya/sshelter/commit/95f59a960b6f1c44f18d20efe884570c7e870c00))
* **ui:** unify neutral surfaces and scrollbar styling ([9586178](https://github.com/ysya/sshelter/commit/9586178dcc98f5a828b562d9f34b8a9da3cffa47))
* **vault:** decrypt a key a second time only when ssh-key refused its scalar's length ([a306a61](https://github.com/ysya/sshelter/commit/a306a61674f39675f6a6040254e8f53841de8de5))
* **vault:** decrypt a key a second time only when ssh-key refused its scalar's length ([70cadde](https://github.com/ysya/sshelter/commit/70cadde59320c0ea899e34bd5709ce920fc2b7be))
* **vault:** read ECDSA keys whose private scalar lost its leading zero ([85910a2](https://github.com/ysya/sshelter/commit/85910a28b9fae8ff51cc3d4b5de45f9bdabef83d))
* **vault:** read ECDSA keys whose private scalar lost its leading zero ([13bc444](https://github.com/ysya/sshelter/commit/13bc444661962978308b0ab1f6bcfbf834fccd53))
* **vault:** refuse in short_scalar what ssh-key refuses in a key with a full-length scalar ([f2e72f6](https://github.com/ysya/sshelter/commit/f2e72f673f5d8ad1e9648c7d78502b3fe4f37a78))
* **vault:** refuse in short_scalar what ssh-key refuses in a key with a full-length scalar ([3b89040](https://github.com/ysya/sshelter/commit/3b89040e3c1e21c1a7054def83ed21ce23e103b9))
* **vault:** wipe the base64 and the decoded key short_scalar holds, and keep the re-padded scalar from moving ([5eb14b2](https://github.com/ysya/sshelter/commit/5eb14b264483e888c83fc4f00a8be34d8bde4df0))
* **vault:** wipe the base64 and the decoded key short_scalar holds, and keep the re-padded scalar from moving ([4a12ed3](https://github.com/ysya/sshelter/commit/4a12ed34ed00387acd0c95965a36c2e10608a7aa))
* **vault:** write an exported key owner-only from its first byte, without a temp file ([723c244](https://github.com/ysya/sshelter/commit/723c24445273382a5dbf37e3cde2a9f91a8af577))
* **windows:** enable native exception context bindings ([e37fa9c](https://github.com/ysya/sshelter/commit/e37fa9cb7574b8f9e513177226f24820218654c9))
* **windows:** handle main window creation failures explicitly ([3d39718](https://github.com/ysya/sshelter/commit/3d39718e085bf3d7db14cc28515d713a4df22c09))
* **windows:** serialize tray startup and persist crash diagnostics ([1db5c2d](https://github.com/ysya/sshelter/commit/1db5c2dc88cc3b7c2a3629f0292d3aad888fbb3e))


### Performance Improvements

* **keys:** list keys off the main thread ([0eecc41](https://github.com/ysya/sshelter/commit/0eecc410ee14c98fb856041a16b627cebd710195))

## [0.16.0](https://github.com/ysya/sshelter/compare/v0.15.1...v0.16.0) (2026-10-01)


### Features

* **ci:** beta channel script that validates beta versions and maintains the updater-beta manifest ([88a9f48](https://github.com/ysya/sshelter/commit/88a9f480f6c617d45900971a81af6ed84b8ce021))
* **relay:** zero-knowledge sync relay on Cloudflare Durable Objects ([c346f83](https://github.com/ysya/sshelter/commit/c346f83fe11a9efdd5b90b5af8d2079b26cd54b4))
* **sync:** background engine with transactional apply, save-time planning and lifecycle mutex ([44a17ff](https://github.com/ysya/sshelter/commit/44a17ff6254e70ceb705a053143f471e46ce95b0))
* **sync:** detect local host block changes with per-block change times ([26390a4](https://github.com/ysya/sshelter/commit/26390a43bfae3a241d670b97fa7c5ac86f2b9315))
* **sync:** expose first_sync_pending; the wizard moves only visible hosts and refetches after failed writes ([c6cf129](https://github.com/ysya/sshelter/commit/c6cf1299d7aba1b277121ea955b9f05fe91f64fd))
* **sync:** frontend hooks, event wiring and migration helpers ([e631b7b](https://github.com/ysya/sshelter/commit/e631b7b638c9748ca0382070987833cd4a4316d7))
* **sync:** let release builds ship without a built-in relay and ask for one in Settings → Sync ([29cd804](https://github.com/ysya/sshelter/commit/29cd804bcfec3befd64dcf7e2b52e683c5f3a54c))
* **sync:** managed hosts file block operations ([b97870f](https://github.com/ysya/sshelter/commit/b97870f2a1e02ea5cc1e58cafbf38fdcde1cf37c))
* **sync:** migrate hosts into the synced file, detect and resolve shadowed aliases by file ([432fe05](https://github.com/ysya/sshelter/commit/432fe055c191b54afb7a25b754d3422798bbd2c0))
* **sync:** migration wizard with file-addressed shadowed alias handling ([f3f3da8](https://github.com/ysya/sshelter/commit/f3f3da8ceea13802bfe9052ebd6570f3e5d206c0))
* **sync:** mnemonic, key derivation and record encryption ([97aa368](https://github.com/ysya/sshelter/commit/97aa368984435d82c11e8351f3b01727ef585b7f))
* **sync:** persist local sync state and keep the mnemonic in the keychain ([e002dc0](https://github.com/ysya/sshelter/commit/e002dc0af9b23ba869ce9241285f7579c82a13c7))
* **sync:** plan/pull-merge/push round with sealed retention and batched uploads ([5f6354b](https://github.com/ysya/sshelter/commit/5f6354b345e9a98fb9e360ad28f30e1291f960a8))
* **sync:** record model, wire envelope and last-writer-wins merge ([6e51d67](https://github.com/ysya/sshelter/commit/6e51d672b3e2fc9e748c000209e9a6000e926d4b))
* **sync:** relay HTTP client with conflict-aware push ([2783365](https://github.com/ysya/sshelter/commit/27833659b9c5856b33c365615ee1a6242d811e79))
* **sync:** settings pane to create, join, inspect and leave a sync chain ([df511a4](https://github.com/ysya/sshelter/commit/df511a48d72fad6a11e3770703fe1ca90a19e7f0))
* **updater:** backend commands to check and install from the Beta update channel ([a653bf7](https://github.com/ysya/sshelter/commit/a653bf777fb2743efff119aeaec355a5cd221624))
* **updater:** Stable/Beta update channel setting and mark sync as beta ([906dff0](https://github.com/ysya/sshelter/commit/906dff0aa821405b2c10ce19b45bb6e34c652fc6))


### Bug Fixes

* **ci:** enforce the exact beta version format and harden the beta channel script ([6a82bea](https://github.com/ysya/sshelter/commit/6a82bea316f07e33c68f23408db04cbbe7d54022))
* **ci:** enforce Windows MSI version limits on betas and clarify republishing ([62fbb16](https://github.com/ysya/sshelter/commit/62fbb16636353a09aad57daf87eedebe63704390))
* **ci:** make build-platform refuse beta tags before building anything ([a6de115](https://github.com/ysya/sshelter/commit/a6de1150a094f63e331256f2c2c7500460c6d2cc))
* **ci:** refresh the Beta manifest when a version is rebuilt and validate it before promoting ([e6f622e](https://github.com/ysya/sshelter/commit/e6f622e806fe50d52c85feaf4e024588b4aa92fa))
* **ci:** refuse existing beta tags, keep betas prerelease and reject leading zeros ([ff9f82b](https://github.com/ysya/sshelter/commit/ff9f82b291cd2d4e80950dc54eb11cf89cd2ee94))
* **ci:** refuse to publish a beta when the tag check cannot reach origin ([e9e1aca](https://github.com/ysya/sshelter/commit/e9e1acad85b50b807e467a01236503a7fdc35a63))
* **sync:** drop a stale ts-expect-error and cover lone ? wildcards ([4c4eeee](https://github.com/ysya/sshelter/commit/4c4eeeebd3a3cb317f2fd8165e4e64969ad0d46e))
* **sync:** fall back to the local relay when the injected relay URL is empty ([5d3911e](https://github.com/ysya/sshelter/commit/5d3911ec2ff43438814986ff629ce59bb02bb927))
* **sync:** keep synced names out of the wizard, wait for the first sync and show sync errors ([35de116](https://github.com/ysya/sshelter/commit/35de11607bcf096977252c22983e17bc3e80a626))
* **sync:** keep the leave dialog open until the request settles ([ed67453](https://github.com/ysya/sshelter/commit/ed67453590e16c62a5b133d241905c1743f733b1))
* **sync:** keep unpushed edits when restoring the synced file and repair a rolled-back relay ([e6a1945](https://github.com/ysya/sshelter/commit/e6a1945c1d7983ae0709d824a7ad5586ff7b3b17))
* **sync:** list failed host moves and distinguish loading from empty in the migration wizard ([f95f451](https://github.com/ysya/sshelter/commit/f95f4518c94b7b5e44a57eb863f60e4f976ad8c5))
* **sync:** one engine per OS user, bounded conflict retries and safer sync rounds ([1baf929](https://github.com/ysya/sshelter/commit/1baf9297e4c80aa88a4b7add5b10bfeb1fd7e1fe))
* **sync:** quiet startup before the config loads, restore a vanished synced file from the chain and harden state and keychain errors ([94e788d](https://github.com/ysya/sshelter/commit/94e788ddb7606fbd0fbb4385ee5f3bf240b5b6a2))
* **sync:** refuse moves that share any synced name or run without the engine, reload after a failed shadow fix ([cdbf943](https://github.com/ysya/sshelter/commit/cdbf943589ace707229aa997ab0f0282adebb83c))
* **sync:** refuse moves that would duplicate a synced alias and reload after a failed move ([657e161](https://github.com/ysya/sshelter/commit/657e1615b0a5e6bb31772a820ba123160960cf0b))
* **sync:** retry a held engine lock briefly and wake the engine after every config load ([3e4783f](https://github.com/ysya/sshelter/commit/3e4783f26407d1fc48e395ec665ee53ad8d49039))
* **sync:** stop a host migration batch at the first failed write and reload from disk ([c263572](https://github.com/ysya/sshelter/commit/c2635728314cdc9cc1009f99f50cbe84aab25270))
* **sync:** surface engine doc reloads, keep unreadable state files and emit outside the lifecycle lock ([0daa74a](https://github.com/ysya/sshelter/commit/0daa74a6ac97932349d0b1d50f52996e01bad9bb))
* **sync:** treat unreadable metadata as an error, never as a missing synced file or state ([305f0a9](https://github.com/ysya/sshelter/commit/305f0a917e153fa33416df2b1fb9fcdb65b02e65))
* **sync:** wake the engine only when a config load changes the synced file, report baseline conflicts, clarify secondary-name refusals ([2661b13](https://github.com/ysya/sshelter/commit/2661b13b26121f5ef0fe983726929f1a5d448db0))
* **updater:** ignore stale channel results and retire the update prompt on any channel change ([ca66e3a](https://github.com/ysya/sshelter/commit/ca66e3ad48291be2b694c10fd5fbc5444cbfe71f))

## [0.15.1](https://github.com/ysya/sshelter/compare/v0.15.0...v0.15.1) (2026-09-01)


### Bug Fixes

* **clipboard:** use native clipboard on Windows ([1052b21](https://github.com/ysya/sshelter/commit/1052b21f4e559366c68dfc5a6e1076f72f282155))

## [0.15.0](https://github.com/ysya/sshelter/compare/v0.14.0...v0.15.0) (2026-08-31)


### Features

* **connect:** auto-fill saved passwords when connecting ([8cc2542](https://github.com/ysya/sshelter/commit/8cc25426b248e8a2408808894ad0508e276835bc))


### Bug Fixes

* **deploy:** make in-app key deploy work on Windows ([2b1319e](https://github.com/ysya/sshelter/commit/2b1319e16c94354be69bf3b3ea9837ac77762df5))

## [0.14.0](https://github.com/ysya/sshelter/compare/v0.13.0...v0.14.0) (2026-08-24)


### Features

* **hosts:** add SSH name copy and fix Windows commands ([65f65c9](https://github.com/ysya/sshelter/commit/65f65c92eae3b807b8f8a5d23c619ca674ecbb5f))

## [0.13.0](https://github.com/ysya/sshelter/compare/v0.12.0...v0.13.0) (2026-08-14)


### Features

* **keys:** hint how to enable the Windows ssh-agent service ([122b0a3](https://github.com/ysya/sshelter/commit/122b0a3c1f5d762a4844abd5fb48120ac37220a1))
* **mcp:** add UI-controlled SSH access ([963467e](https://github.com/ysya/sshelter/commit/963467e5b5d26b8d9d78ea6e56a27e1ca14f7836))

## [0.12.0](https://github.com/ysya/sshelter/compare/v0.11.0...v0.12.0) (2026-08-14)


### Features

* **windows:** build Windows installers and launch wt/cmd terminals ([455fa6b](https://github.com/ysya/sshelter/commit/455fa6ba61b6a38479a0e4e8f5e17ff20f8c3d37))

## [0.11.0](https://github.com/ysya/sshelter/compare/v0.10.0...v0.11.0) (2026-08-13)


### Features

* **config:** new-config-file dialog with live include preview ([9c3ac32](https://github.com/ysya/sshelter/commit/9c3ac32b1b58e87f70f2b3ce9dffae42004d25c0))
* **config:** plan and create included config files ([f1fe215](https://github.com/ysya/sshelter/commit/f1fe215a8d16d4b49e8fcef3a3b55cbad4a17561))
* **host-list:** create a new config file from every file picker ([b3668d0](https://github.com/ysya/sshelter/commit/b3668d0df7a17fd8e2ad62014ae1d64a927dba4d))

## [0.10.0](https://github.com/ysya/sshelter/compare/v0.9.0...v0.10.0) (2026-08-13)


### Features

* **host-list:** drag a host onto another file group to move it ([453593f](https://github.com/ysya/sshelter/commit/453593f268643e1de4219e58fc1f2082defa4676))
* **host-list:** hover actions menu with move and remove ([efb67e4](https://github.com/ysya/sshelter/commit/efb67e48fd620d864669d66be3513274ad0968ee))
* **host-list:** multi-select with batch move, tag and remove ([c8e375a](https://github.com/ysya/sshelter/commit/c8e375a7cddb8153bda3d9c33e67d22c0109d01f))

## [0.9.0](https://github.com/ysya/sshelter/compare/v0.8.0...v0.9.0) (2026-08-13)


### Features

* **host-list:** add #tag [@user](https://github.com/user) search prefixes ([9e26e08](https://github.com/ysya/sshelter/commit/9e26e083f09243a83e539a116d22acfd10dfbfa2))
* **host-list:** group hosts by file or by tag ([4bc643b](https://github.com/ysya/sshelter/commit/4bc643b3ba6f9344e6e509826fc88688e574632c))
* **host-list:** show tag chips on host rows ([9c7b905](https://github.com/ysya/sshelter/commit/9c7b905a3fba7867087fc77e8fae0f1262d76e36))
* **palette:** surface recent connections first ([daae0d2](https://github.com/ysya/sshelter/commit/daae0d297a3dd5f8a068ff16c51ab860e80fb87b))


### Bug Fixes

* **host-editor:** demote deploy button to the menu once a key is configured ([29df22f](https://github.com/ysya/sshelter/commit/29df22f7e95b7fad509538bd08144e94cafff8d6))

## [0.8.0](https://github.com/ysya/sshelter/compare/v0.7.0...v0.8.0) (2026-08-13)


### Features

* **deploy:** add editor, palette, hygiene and keys-dialog entry points ([b73501e](https://github.com/ysya/sshelter/commit/b73501e0b218cb5bccd870ae8f392f965b7c4677))
* **deploy:** add identity-file write-back decision helpers ([c690d74](https://github.com/ysya/sshelter/commit/c690d7450e452535e2443e5dad2e3792d9471e2a))
* **deploy:** write IdentityFile back after a successful deploy ([7c3169f](https://github.com/ysya/sshelter/commit/7c3169fb7c3248e605ceb9b922771c88f50fdca1))
* **host-editor:** pick IdentityFile from detected keys or a file dialog ([e939e1a](https://github.com/ysya/sshelter/commit/e939e1a24b86126678d5edff69ae141abd291d14))


### Bug Fixes

* **ui:** disable autocorrect and autocapitalize on all text inputs ([d806a66](https://github.com/ysya/sshelter/commit/d806a66ba7afcd59a1705df1f995ad493ec8f502))

## [0.7.0](https://github.com/ysya/sshelter/compare/v0.6.1...v0.7.0) (2026-08-13)


### Features

* **askpass:** add SSH_ASKPASS helper mode with prompt whitelist ([e413437](https://github.com/ysya/sshelter/commit/e413437095fcb199c2d5517e229fc242d0cfd2e0))
* **askpass:** dispatch to helper mode before Tauri init ([be79556](https://github.com/ysya/sshelter/commit/be79556b1ff7c295766123fa477fdcd8c7c90d54))
* **deploy:** add deploy/precheck/secrets Tauri commands ([1b1b449](https://github.com/ysya/sshelter/commit/1b1b4491f09c6f26de1491b92bc817bf8d72052e))
* **deploy:** add host key precheck against known_hosts ([dbd93c0](https://github.com/ysya/sshelter/commit/dbd93c0b4bf7633281678dad90d1b3e4e6a21cb6))
* **deploy:** add in-app key deployment dialog ([b3c3780](https://github.com/ysya/sshelter/commit/b3c3780a63944832f5a00e69fb2ffad32b70520d))
* **deploy:** add pure argv builder, remote script and outcome classifier ([a343133](https://github.com/ysya/sshelter/commit/a343133f5e57d6b416d123c681744a44db4de36e))
* **deploy:** warn about old OpenSSH and password-blocking config ([94c8b19](https://github.com/ysya/sshelter/commit/94c8b1981de7d575fa2c7550b4a0214d71203744))
* **host-editor:** manage the host password stored in the OS keychain ([79f70fd](https://github.com/ysya/sshelter/commit/79f70fdd0c74817179c92b84506ce70594892542))
* **host-list:** right-click a host to deploy a key ([777fe89](https://github.com/ysya/sshelter/commit/777fe89d99b2968278b6bc6e232eb86f6683ea53))
* **queries:** add deploy and host-password hooks ([d6a89a9](https://github.com/ysya/sshelter/commit/d6a89a9ba8ffab921ef7715d51c84814134e1eed))
* **secrets:** add OS keychain wrapper for per-host passwords ([be59a76](https://github.com/ysya/sshelter/commit/be59a76211a2c456fed964edde808c784f8ef3a5))


### Bug Fixes

* **askpass:** anchor prompt whitelist to real OpenSSH client behavior ([325b34c](https://github.com/ysya/sshelter/commit/325b34ce49810ad6cf3ba54e4dd4f749c141fd6e))
* **askpass:** correct module doc and use lossy argv decoding ([e1a3c68](https://github.com/ysya/sshelter/commit/e1a3c683729249182c093aed44bacf75a22dd4cf))
* **deploy-ui:** trust the host key by confirmed fingerprint, not key line ([d0ee77d](https://github.com/ysya/sshelter/commit/d0ee77d28aac33e279a2268652378752c03b430b))
* **deploy:** close config/timeout/keychain gaps in the deploy commands ([a075bbd](https://github.com/ysya/sshelter/commit/a075bbdb81d51166d3d2ea41f2159d9fce45aeae))
* **deploy:** guard authorized_keys corruption and misclassified auth failures ([aac2fc9](https://github.com/ysya/sshelter/commit/aac2fc9e228c37a6a3b893a401ecad192c146c33))
* **deploy:** parse known_hosts markers so CA-trusted and revoked hosts are handled correctly ([646ac75](https://github.com/ysya/sshelter/commit/646ac75f278335787b78a620de8e4a11d9dbe1e1))
* **secrets:** trust any keyring error as unavailable, guard test cleanup ([5f1e44a](https://github.com/ysya/sshelter/commit/5f1e44a4f264614ed4725c3b0f267871d678e66a))

## [0.6.1](https://github.com/ysya/sshelter/compare/v0.6.0...v0.6.1) (2026-06-19)


### Bug Fixes

* **host-list:** show the Defaults group at the top of each file section ([022087a](https://github.com/ysya/sshelter/commit/022087a90dd58c55e1c72338e5229e472d08f9c6))

## [0.6.0](https://github.com/ysya/sshelter/compare/v0.5.1...v0.6.0) (2026-06-19)


### Features

* **host-list:** add target-file resolver for right-click add-host ([3934ab1](https://github.com/ysya/sshelter/commit/3934ab1d50f41658c75bcedc37aa41269bb45dbd))
* **host-list:** right-click file headers to add a host, view, or rename ([b809e95](https://github.com/ysya/sshelter/commit/b809e95ddf5bcc81eee4d984ee46ea920777e036))
* **host-list:** seed AddHostDialog target from right-click file ([c71a7a7](https://github.com/ysya/sshelter/commit/c71a7a75c2fa41bf2841fd73a6e479577af2e2c1))
* **host-list:** track right-click add-host target file in ui store ([33288f2](https://github.com/ysya/sshelter/commit/33288f2aa0821a2d8311a2cab5a960a33cbe6788))
* **ui:** add context-menu primitive ([80155e0](https://github.com/ysya/sshelter/commit/80155e03ac7d3061c285b4fe6144c6d4ae8684fc))

## [0.5.1](https://github.com/ysya/sshelter/compare/v0.5.0...v0.5.1) (2026-06-12)


### Bug Fixes

* **ui:** keep toasts clickable above modal dialogs ([cf668fd](https://github.com/ysya/sshelter/commit/cf668fddba13bbb787b61384c8fb98a2fe29ff88))
* **updater:** keep checking for updates while the app runs ([2b0a1ab](https://github.com/ysya/sshelter/commit/2b0a1aba5990e1d7a8ba7fdc1ea8ea598e8b1fa9))

## [0.5.0](https://github.com/ysya/sshelter/compare/v0.4.0...v0.5.0) (2026-06-11)


### Features

* **app:** launch-at-login, global hotkey, settings export/import, ⌘F/⌘N ([636144b](https://github.com/ysya/sshelter/commit/636144b7dfec191bc515ff7b7db0776235ce86b0))
* **hosts:** move/duplicate host across files, per-host terminal override, raw file viewer ([4eb8e52](https://github.com/ysya/sshelter/commit/4eb8e52751db1dc8a29733f1497b4cd4b162801c))
* **keys:** SSH key management — list/fingerprints/agent status, generate ed25519, copy pubkey, ssh-copy-id deploy via terminal ([c54f1ab](https://github.com/ysya/sshelter/commit/c54f1ab1038a8154dca0ab2c3cc3f869d09b32b7))
* **known-hosts:** known_hosts viewer — search + safe entry removal (lossless, backed up) ([0130f51](https://github.com/ysya/sshelter/commit/0130f510fbddd2f9bd375a914cef7191fbc63a7d))
* **ui:** drag-to-reorder hosts within a config file ([2226433](https://github.com/ysya/sshelter/commit/2226433cf3cba13036fe7df03a76c23f5799820e))
* **ui:** user-adjustable text size (Settings &gt; Appearance, scales the rem-based UI) ([09b9d2a](https://github.com/ysya/sshelter/commit/09b9d2ab0e316399af4826c18f0f4a5d307b3d86))


### Bug Fixes

* **config:** address option toggles by occurrence index (same-keyword pairs hit the wrong line) ([bbbf10f](https://github.com/ysya/sshelter/commit/bbbf10f96c5506418c59881504ffd274976cf41d))
* **ui:** overlay buttons centered with translate (-translate-y-1/2) lost ([4eb8e52](https://github.com/ysya/sshelter/commit/4eb8e52751db1dc8a29733f1497b4cd4b162801c))

## [0.4.0](https://github.com/ysya/sshelter/compare/v0.3.0...v0.4.0) (2026-06-11)


### ⚠ BREAKING CHANGES

* **config:** existing next-to-file .bak snapshots are moved into the new backups root on first load; restore only accepts backups inside the new location.

### Features

* **config:** rename host — lossless Host-line pattern editing from the editor header ([6ea2e1a](https://github.com/ysya/sshelter/commit/6ea2e1a979cb0e482cbde85ea99b635fff0ad4da))
* **ui:** sidebar v2 — file scope filter, compact rows, sticky headers, wildcard defaults footer, persisted nav state ([0e7cb97](https://github.com/ysya/sshelter/commit/0e7cb97b00d0430dae6a19ea1ba68812d0f05414))
* **ui:** user-defined display aliases for config file groups (double-click to rename) ([b450afc](https://github.com/ysya/sshelter/commit/b450afce1a5c1651781a3a438ee20ce56e807995))


### Bug Fixes

* **config:** relocate backups out of ssh-visible dirs (glob Includes were loading .bak files) ([c7c4707](https://github.com/ysya/sshelter/commit/c7c47078a24c427bfb12bfe5f54b70c4bb63e706))
* **ui:** label colliding config files by their distinctive ancestor (orbstack, not ssh/config) ([0c236ac](https://github.com/ysya/sshelter/commit/0c236ac891a94332044ad5f3ef4a97d551c76ff9))

## [0.3.0](https://github.com/ysya/sshelter/compare/v0.2.0...v0.3.0) (2026-06-10)


### Features

* **app:** auto-update via tauri-plugin-updater ([10f096b](https://github.com/ysya/sshelter/commit/10f096ba5f193d2ade835cb6ab8dbb51fa9851a9))

## 0.2.0 (2026-06-10)


### Features

* add app_platform smoke command and wire error/fsutil modules ([55b35a2](https://github.com/ysya/sshelter/commit/55b35a2e26d0ca40f42a5fbf9e90129694ee95de))
* add AppError unified command error type ([af03563](https://github.com/ysya/sshelter/commit/af03563bcd9af9692e4b9bd53fb69b2f44114d6d))
* **config:** app state + config_* Tauri commands + safe write path ([5647071](https://github.com/ysya/sshelter/commit/5647071468752d17298580d52da12c9417b16fb7))
* **config:** backup history listing + safe restore ([26cc242](https://github.com/ysya/sshelter/commit/26cc242d88a8a17153850232e0d0a315a4fec071))
* **config:** CST edit operations (set/add/remove/toggle/reorder/group) ([a4a5099](https://github.com/ysya/sshelter/commit/a4a5099a5d46b8fd35d42a0a0eb387201e6f4edf))
* **config:** CST model + quote-aware single-line lexer ([fa67dec](https://github.com/ysya/sshelter/commit/fa67dec2bce93f63bcfc9a147200f94fbe13859c))
* **config:** intelligence module — effective-config (ssh -G), linter, ProxyJump chain, key-hygiene ([3a70ba8](https://github.com/ysya/sshelter/commit/3a70ba8ba946ffeb9e12e0fa81ca5bd13dfe1c96))
* **config:** lossless parser + serializer with golden round-trip corpus ([de4b150](https://github.com/ysya/sshelter/commit/de4b150f51b52cffc1ba219f602bbbbc63e96346))
* **config:** multi-file Include loading + host DTOs ([2d196b6](https://github.com/ysya/sshelter/commit/2d196b6fe68e9878f538ee936391343c31673948))
* **connect:** terminal launcher with per-emulator argv + alias validation ([05f10f1](https://github.com/ysya/sshelter/commit/05f10f110b949328d8f1ab58a894b7f1e2e0d3b2))
* **core:** settings backend — lint rule ids, backup retention, tray toggle, close-to-tray, iTerm2 new-tab ([c92ed27](https://github.com/ysya/sshelter/commit/c92ed27ac5a073230f84580afe1ae70990cb9f09))
* **discover:** known_hosts + Tailscale host discovery ([c861d81](https://github.com/ysya/sshelter/commit/c861d81a664dd6994c5c3d9092719c138aad6139))
* **error:** add AppError::Parse variant ([7136393](https://github.com/ysya/sshelter/commit/7136393551de59c48b60a3bb32603fc5c1ec638e))
* establish ts-rs Rust-&gt;TS type bridge (Fingerprint) ([9d36ce3](https://github.com/ysya/sshelter/commit/9d36ce3be6e98f17a097fb76ea3ee5f57c99b479))
* **fsutil:** fsync parent dir after rename; document symlink/perms semantics ([43db87b](https://github.com/ysya/sshelter/commit/43db87b8ddb0129b7a0885ee145a9509b3740c0a))
* **fsutil:** safe file IO — atomic write, perms, backup, drift detection ([95d273b](https://github.com/ysya/sshelter/commit/95d273bf432ebcd994275fdc93dbc4820df246ec))
* **tray:** menubar quick-connect menu rebuilt on config load ([bae8a6e](https://github.com/ysya/sshelter/commit/bae8a6ea38430ff87e51378c7afc7b0e4754e8fb))
* **ui:** center the host editor at a comfortable column width (System Settings style) ([e04ddd4](https://github.com/ysya/sshelter/commit/e04ddd450b3b41d8e73bbbabca3f3d149011224b))
* **ui:** collapsible sidebar groups + disambiguate duplicate group labels (shortest-unique path) ([36ec195](https://github.com/ysya/sshelter/commit/36ec195d565be69019988143286eb6fa5625c068))
* **ui:** command palette (⌘K) with connect/edit + terminal picker + per-row connect ([7d7ad65](https://github.com/ysya/sshelter/commit/7d7ad65aa8f6802ac19b32f7caeef29bbf2dd169))
* **ui:** config editor data layer, field-diff logic, app shell + host list ([ef06e51](https://github.com/ysya/sshelter/commit/ef06e51f40a69a416fda97ee00cd4152bc3aac52))
* **ui:** config intelligence panels + lint/discover/history dialogs ([17b09d9](https://github.com/ysya/sshelter/commit/17b09d9f1304614ac4b32dc8d8a357b1158693a4))
* **ui:** host editor, add/remove host, group/tags, drift banner ([4713c29](https://github.com/ysya/sshelter/commit/4713c2900dc8f9b373131456e701d5dbc0686f30))
* **ui:** native instrument-panel redesign — stacked editor, system fonts (mono for values), graphite + system-blue, source-list, refined chrome ([ed87420](https://github.com/ysya/sshelter/commit/ed87420d0b15a0446567aa86cc17a97755ec9f12))
* **ui:** native macOS desktop shell — fixed scroll regions, overlay titlebar, compact density, settings-style editor ([3cb1974](https://github.com/ysya/sshelter/commit/3cb197406776d85f68bffa097e66b3b3a140c62d))
* **ui:** refined terminal-shelter redesign + dark mode ([d230b9e](https://github.com/ysya/sshelter/commit/d230b9e18b751cc103461d81064c3e61fc2f3c96))
* **ui:** Settings sheet (⌘,) — move theme + default terminal out of the toolbar ([efbc506](https://github.com/ysya/sshelter/commit/efbc50623af52022c53476b15a02a34d8eb7807f))
* **ui:** sidebar Settings window — tray, close-to-tray, new-tab connect, config path, backup retention, discovery/drift/lint controls ([1697c82](https://github.com/ysya/sshelter/commit/1697c82eefcc7cb52bd7fe14c4329c471d40cdb8))
* **ui:** toolbar reload-from-disk button (manual refresh after external edits) ([30c3575](https://github.com/ysya/sshelter/commit/30c3575351c0c8f56ca335b1544849842249f207))
* **ui:** two-pane host editor — live ssh_config preview fills wide windows, stacks when narrow ([a5c76c3](https://github.com/ysya/sshelter/commit/a5c76c3dbfaf9a39f17c087b215bf5bb07b8f81d))
* wire TanStack Query + Zustand + app_platform IPC smoke ([29a8fb9](https://github.com/ysya/sshelter/commit/29a8fb947d36560938422e6c0c643724157ffc0d))


### Bug Fixes

* **config:** clamp backup retention to &gt;=1 (0 would prune the fresh backup) ([231b874](https://github.com/ysya/sshelter/commit/231b874cea7a6e3b2158c9ba7de327f4264d7b74))
* **config:** lint matches secondary host aliases, skips disabled directives + ProxyJump none; chain handles cross-host cycles ([5f66f19](https://github.com/ysya/sshelter/commit/5f66f19e97dbd11dcb4742c6a447d27ae512a590))
* **config:** preserve trailing whitespace in lexer split via trailing_ws field ([bfd5f1f](https://github.com/ysya/sshelter/commit/bfd5f1ff8f6a3bc71302dd1d315e788fa33ca33b))
* **config:** refuse to overwrite externally-changed files (drift conflict guard) ([235cf20](https://github.com/ysya/sshelter/commit/235cf20514f6abf090d233cdedd05c8f70c64c9d))
* **config:** skip unreadable Include files instead of aborting whole load ([f5510b5](https://github.com/ysya/sshelter/commit/f5510b585d4fc75390b2c483b64a576a7efc1183))
* **config:** strip newlines from values, insert new fields before trailing blank, doc host-disable asymmetry ([d602570](https://github.com/ysya/sshelter/commit/d602570902893da6cbfae56bcdb68a84c01df0f5))
* **connect:** reject leading-dash aliases (ssh argument-injection / -F config RCE) ([c58c733](https://github.com/ysya/sshelter/commit/c58c733903a8d46ef18039a1b79354de93796c54))
* **ui:** bump root font-size 13px→15px so body text lands at the intended ~13px (was rendering too small) ([b618d4c](https://github.com/ysya/sshelter/commit/b618d4c62346525b002bf4c5f0f9c68157d2d209))
* **ui:** hide number-input spinner steppers (type the value directly) ([482812c](https://github.com/ysya/sshelter/commit/482812c0f1b3e1364dd2dd24dfcb0197bdc87dd5))
* **ui:** host rows show resolved user@hostname as a distinct subtitle (no more duplicated alias) ([52c1292](https://github.com/ysya/sshelter/commit/52c129237454fb36a2685e63cffa9bedcb7735e7))
* **ui:** tri-state (yes/no/unset) selects so editing never silently deletes an explicit 'no' line ([4f8ecf3](https://github.com/ysya/sshelter/commit/4f8ecf387781a5770c3facaa79d7eb84daa1e85d))
* **window:** grant core:window start-dragging + toggle-maximize so the toolbar drags the window ([8a19dc0](https://github.com/ysya/sshelter/commit/8a19dc06651fa778de5662c5fa1c3ea71ed46d44))


### Miscellaneous Chores

* release 0.1.0 ([bc44ffa](https://github.com/ysya/sshelter/commit/bc44ffa6817fd9627d7fe3fc0d077b230a3fc2a2))
* release 0.2.0 ([237c744](https://github.com/ysya/sshelter/commit/237c744b72a0412bd007d1e4528400bfe363cae4))
