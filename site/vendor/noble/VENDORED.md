# Vendored: ML-DSA verification for the website

The page verifies hybrid signatures in the browser. WebCrypto has ECDSA P-384 but no ML-DSA yet, so `site/verify.js` imports `ml_dsa87` / `ml_dsa65` from the files below: an unmodified subset of three MIT-licensed, audited packages by Paul Miller (paulmillr/noble-*), with only their bare `@noble/...` imports rewritten to relative paths and source-map comments dropped. Nothing else is loaded, and only when a hybrid signature is checked.

| package | version | released | tarball | integrity (npm) |
|---|---|---|---|---|
| @noble/post-quantum | 0.7.1 | 2026-08-27 | https://registry.npmjs.org/@noble/post-quantum/-/post-quantum-0.7.1.tgz | sha512-+P9981IiAnVh+rmcubozzVwrEy3XsN/tMhTnvsjV9VDaYpOnNCqWqKo2FLWxbu92YHfjGIlE5XnW175UK+ln+Q== |
| @noble/hashes | 2.4.0 | 2026-08-27 | https://registry.npmjs.org/@noble/hashes/-/hashes-2.4.0.tgz | sha512-X5XaVWZIBCT7HHZGm5I7ZQXDwLG+bGXuSrMQAW+7Zvl87h1kmc1ZB1VSRJcpUfoUrGQp4Fkoxm5kZ+Ms+aW+eA== |
| @noble/curves | 2.4.0 | 2026-08-27 | https://registry.npmjs.org/@noble/curves/-/curves-2.4.0.tgz | sha512-P4/62zrgfH33CneE3Dn4WhJVA22YUU0eR51wKIan4NVRvwsA0YnPTwWGpNbpuacSujmSFLvyzpyuR30+fbq2Ew== |

To update: `npm pack` each package at the new version (released two weeks or more ago), copy the same files, rewrite the imports, and update this table and the hashes; `test/site.test.ts` checks the page against the node.

sha256 of each vendored file:

```
40d2659f2e630ea1d499cde2e4a166a572a35d2191c6a589c672ac92f463ea06  curves/abstract/fft.js
3fd76af533a3c544a4f39f51e39a48e2d118ce5a28accdaf2aecc2b5f838fd71  curves/abstract/modular.js
8693d78c178b5c43abe2b5889a7710f920697089c0556f4b5035e5c250229828  curves/utils.js
ba1517585e56ad61924a4842239d894c7812facded6482ec55cdb828567dc422  hashes/_md.js
b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102  hashes/_u64.js
fec9f8f3aeda785ea2de91cc4c059d54ef98196261c026c43f48341007ae52c9  hashes/hmac.js
690553a41af2fdd1e32ff6b534ba8508e95f1861c09c2d62fe762b6b501e09be  hashes/legacy.js
471746bba6ec4c6238ca41358d1d3b40b6ff31cf3363f0b4d550c649c1a8e83b  hashes/sha2.js
9a81e1edb24eae27b335533220167609cfb58008c5690e140ce478acdc669f32  hashes/sha3.js
1ba3b1fe434318418c256236798e5afff5b4cc41773d3e3d320e4e7484beb6cb  hashes/utils.js
e6b79cfcfac64f2079e0f51a435eba36dfd6f7b91670495ec5fb20d85f4d9c00  post-quantum/_crystals.js
6329c9239aefcaa3fd9c1dfd831d569aaa637399ce46f0e3bdeb9fab65d1b863  post-quantum/ml-dsa.js
6c0b7e41ec22c8ab56c41d0e7656244d1bb78f846e6144009a3aded61ec04de0  post-quantum/utils.js
```
