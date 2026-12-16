# Reach — Node.js dependency review evidence

**Review evidence only; not a final shipped-product SBOM or legal clearance.**

Baseline: `99652a691cd972929cf55308dc9290c267d852e9`. All entries of the Browser and MCP npm lockfiles, including one development-only entry. No package code installed or executed.

- Source: exact npm registry archives referenced by committed lockfiles; SHA-512 integrity and package name/version checked.
- Archive matches: 98/98; license metadata matches: 98/98; identified legal files: 98/98.
- Non-dev entries: 97; development-only entries: 1.
- Full receipt SHA-256: `9898e5e18c517062f54bff42d4993c16b81b3ef0684e7a022e390abade9e75b8`

## Lockfile identity

- `poc/browser/package-lock.json`: `1b40c1cf46c21c593182c8c48cace15ede205257f1c3f0980eeef7525ff51b05`
- `poc/mcp/package-lock.json`: `e20194a0643b8acf9271e5efc3ffc2c1e1e5e868e5cb81e257750426c485c910`

## License distribution

| License | Entries |
| --- | ---: |
| Apache-2.0 | 3 |
| BSD-2-Clause | 1 |
| BSD-3-Clause | 2 |
| ISC | 7 |
| MIT | 85 |

## Verified archive inventory

| Lock | Package | Version | Scope | License | Legal files | Integrity (matches lock) |
| --- | --- | --- | --- | --- | --- | --- |
| browser | @playwright/test | 1.63.0 | dev | Apache-2.0 | LICENSE, NOTICE | `sha512-oxMK4vllB9RK5NQ2l1pq1IfOf2AvnEuj/vYGDj0H2nMtmtZpKtCwt/l00GEO6xjGfpBNAvjovvYdCm50dRQkpQ==` |
| browser | playwright | 1.63.0 | non-dev | Apache-2.0 | LICENSE, NOTICE | `sha512-+7ziBLidS4NaNCdt57SUDT+wYmmd5fmiQejUic/kb+YsYSCPyOOE9sebzMjNmQrsnNpDJqd4WHvV/8lfKfUDUg==` |
| browser | playwright-core | 1.63.0 | non-dev | Apache-2.0 | LICENSE, NOTICE | `sha512-rYCsBF/M5HjUch52bbtVONEFjv6Xu8sm8h72dNlR5bzIE1fvC/bxgspzkjSfU+MweEMmPM8KJebG6nnyxo5mCg==` |
| mcp | @hono/node-server | 2.1.11 | non-dev | MIT | LICENSE | `sha512-KzKz9vl4vvr1vgLHamj+g5uonbrj5NwAdO3yzOS6cd2HjALVeOgTgeZOyAzNxejbkfOOPIcvuf/Tg8l1pEFLog==` |
| mcp | @modelcontextprotocol/sdk | 1.32.2 | non-dev | MIT | LICENSE | `sha512-SWsVtH/0vULSQStoZ6xxH2K09Li8fXYTMC64ZeogCdpZ3XSi1eCPOByV1OpuJxuI3OcmHhosDWYyii07tpPsLw==` |
| mcp | accepts | 2.0.0 | non-dev | MIT | LICENSE | `sha512-5cvg6CtKwfgdmVqY1WIiXKc3Q1bkRqGLi+2W/6ao+6Y7gu/RCwRuAhGEzh5B4KlszSuTLgZYuqFqo5bImjNKng==` |
| mcp | ajv | 8.20.0 | non-dev | MIT | LICENSE | `sha512-Thbli+OlOj+iMPYFBVBfJ3OmCAnaSyNn4M1vz9T6Gka5Jt9ba/HIR56joy65tY6kx/FCF5VXNB819Y7/GUrBGA==` |
| mcp | ajv-formats | 3.0.1 | non-dev | MIT | LICENSE | `sha512-8iUql50EUR+uUcdRQ3HDqa6EVyo3docL8g5WJ3FNcWmu62IbkGUue/pEyLBW8VGKKucTPgqeks4fIU1DA4yowQ==` |
| mcp | body-parser | 2.4.0 | non-dev | MIT | LICENSE | `sha512-Ifk1KcLrxaGt1occQagQNFNNOqRt1LFuehEnHHzB8Z6cRgIxRU1TBaiIsUiCdA+gy5PL7Y1IX31DNKkRmxtXjQ==` |
| mcp | content-type | 2.1.0 | non-dev | MIT | LICENSE | `sha512-mj7UPXE0jaqaOsukNZRUEfEi2AcL7C/vwmwcHV0O97eO1E1pxBZuyjlZrx5seTaNBg1U6+o35wpa35Qfcc+7ag==` |
| mcp | bytes | 3.1.2 | non-dev | MIT | LICENSE | `sha512-/Nf7TyzTx6S3yRJObOAV7956r8cr2+Oj8AC5dt8wSP3BQAoeX58NoHyCU8P8zGkNXStjTSi6fzO6F0pBdcYbEg==` |
| mcp | call-bind-apply-helpers | 1.0.2 | non-dev | MIT | LICENSE | `sha512-Sp1ablJ0ivDkSzjcaJdxEunN5/XvksFJ2sMBFfq6x0ryhQV/2b/KwFe21cMpmHtPOSij8K99/wSfoEuTObmuMQ==` |
| mcp | call-bound | 1.0.4 | non-dev | MIT | LICENSE | `sha512-+ys997U96po4Kx/ABpBCqhA9EuxJaQWDQg7295H4hBphv3IZg0boBKuwYpt4YXp6MZ5AmZQnU/tyMTlRpaSejg==` |
| mcp | content-disposition | 2.0.1 | non-dev | MIT | LICENSE | `sha512-e+H0ZXHSWYrENhQzw1LPuP4oF5MzVKmDU6d3hxlvaPEYLLg62MxtQNPRx4SYSuYJSBUgnQIG4HIN2tEtNv7Dog==` |
| mcp | content-type | 1.0.5 | non-dev | MIT | LICENSE | `sha512-nTjqfcBFEipKdXCv4YDQWCfmcLZKm81ldF0pAopTvyrFGVbcR6P/VAAd5G7N+0tTr8QqiU0tFadD6FK4NtJwOA==` |
| mcp | cookie | 0.7.2 | non-dev | MIT | LICENSE | `sha512-yki5XnKuf750l50uGTllt6kKILY4nQ1eNIQatoXEByZ5dWgnKqbnqmTrBE5B4N7lrMJKQ2ytWMiTO2o0v6Ew/w==` |
| mcp | cookie-signature | 1.2.2 | non-dev | MIT | LICENSE | `sha512-D76uU73ulSXrD1UXF4KE2TMxVVwhsnCgfAyTg9k8P6KGZjlXKrOLe4dJQKI3Bxi5wjesZoFXJWElNWBjPZMbhg==` |
| mcp | cors | 2.8.6 | non-dev | MIT | LICENSE | `sha512-tJtZBBHA6vjIAaF6EnIaq6laBBP9aq/Y3ouVJjEfoHbRBcHBAHYcMh/w8LDrk2PvIMMq8gmopa5D4V8RmbrxGw==` |
| mcp | cross-spawn | 7.1.1 | non-dev | MIT | LICENSE | `sha512-5C1f5EJPk6MZcJQRmWrfv8T5Vo+9H/OIZTOJdrTAZlmQDeMdmZxMQD6IHJMkvmF253SajbDvJ8UHJy3xjj9tyA==` |
| mcp | debug | 4.4.3 | non-dev | MIT | LICENSE | `sha512-RGwwWnwQvkVfavKVt22FGLw+xYSdzARwm0ru6DhTVA3umU5hZc28V3kO4stgYryrTlLpuvgI9GiijltAjNbcqA==` |
| mcp | depd | 2.0.0 | non-dev | MIT | LICENSE | `sha512-g7nH6P6dyDioJogAAGprGpCtVImJhpPk/roCzdb3fIh61/s/nPsfR6onyMwkCAR/OlC3yBC0lESvUoQEAssIrw==` |
| mcp | dunder-proto | 1.0.1 | non-dev | MIT | LICENSE | `sha512-KIN/nDJBQRcXw0MLVhZE9iQHmG68qAVIBg9CqmUYjmQIhgij9U5MFvrqkUL5FbtyyzZuOeOt0zdeRe4UY7ct+A==` |
| mcp | ee-first | 1.1.1 | non-dev | MIT | LICENSE | `sha512-WMwm9LhRUo+WUaRN+vRuETqG89IgZphVSNkdFgeb6sS/E4OrDIN7t48CAewSHXc6C8lefD8KKfr5vY61brQlow==` |
| mcp | encodeurl | 2.0.3 | non-dev | MIT | LICENSE | `sha512-mIteYONiEfc4xWf2F1WXovh1c8npzS00vNeiUPdwFF+QlVJni+gNvpQltLMQhob8rew/bWWc/bGTuUr0EUGt0w==` |
| mcp | es-define-property | 1.0.1 | non-dev | MIT | LICENSE | `sha512-e3nRfgfUZ4rNGL232gUgX06QNyyez04KdjFrF+LTRoOXmrOgFKDg4BCdsjW8EnT69eqdYGmRpJwiPVYNrCaW3g==` |
| mcp | es-errors | 1.3.0 | non-dev | MIT | LICENSE | `sha512-Zf5H2Kxt2xjTvbJvP2ZWLEICxA6j+hAmMzIlypy4xcBg1vKVnx89Wy0GbS+kf5cwCVFFzdCFh2XSCFNULS6csw==` |
| mcp | es-object-atoms | 1.1.2 | non-dev | MIT | LICENSE | `sha512-HWcBoN6NileqtSydK2FqHbS/LoDd2pqrnQHLyJzBj4kOp/ky2MWMN694xOfkK8/SnUsW2DH7EfyVlydKCsm1Zw==` |
| mcp | escape-html | 1.0.3 | non-dev | MIT | LICENSE | `sha512-NiSupZ4OeuGwr68lGIeym/ksIZMJodUGOSCZ/FSnTxcrekbvqrgdUxlJOMpijaKZVjAJrWrGs/6Jy8OMuyj9ow==` |
| mcp | etag | 1.8.1 | non-dev | MIT | LICENSE | `sha512-aIL5Fx7mawVa300al2BnEE4iNvo1qETxLrPI/o05L7z6go7fCw1J6EQmbK4FmJ2AS7kgVF/KEZWufBfdClMcPg==` |
| mcp | eventsource | 3.0.7 | non-dev | MIT | LICENSE | `sha512-CRT1WTyuQoD771GW56XEZFQ/ZoSfWid1alKGDYMmkt2yl8UXrVR4pspqWNEcqKvVIzg6PAltWjxcSSPrboA4iA==` |
| mcp | eventsource-parser | 3.1.1 | non-dev | MIT | LICENSE | `sha512-EKN1vKAMcZ8MlYMpaNuxN6R9yakzH6uajHcHVTqWJzvu5pWw9DyhbP35HH8MVBQ+dZjAfDxk+A8NiR9KWaXiyQ==` |
| mcp | express | 5.3.0 | non-dev | MIT | LICENSE | `sha512-qCqy1xSoaugxOD4IVHb1ZWdkvCF2W3aE2okKouWj8VwJ+ztskSiXoBnCSJqfKT+cVPJhuJqe9YLbY425+Zh00g==` |
| mcp | express-rate-limit | 8.7.5 | non-dev | MIT | license | `sha512-wi+v38cx2EqD0JnhE/e74o5tFqKWUOAPFJIgyEiqJ8v2MNpoOAA3kI2hXYOI+YM+HE5yqbdAlVxm2GqOIeYOgA==` |
| mcp | content-type | 2.1.0 | non-dev | MIT | LICENSE | `sha512-mj7UPXE0jaqaOsukNZRUEfEi2AcL7C/vwmwcHV0O97eO1E1pxBZuyjlZrx5seTaNBg1U6+o35wpa35Qfcc+7ag==` |
| mcp | fast-deep-equal | 3.1.3 | non-dev | MIT | LICENSE | `sha512-f3qQ9oQy9j2AhBe/H9VC91wLmKBCCU/gDOnKNAYG5hswO7BLKj09Hc5HYNz9cGI++xlpDCIgDaitVs03ATR84Q==` |
| mcp | fast-uri | 3.1.9 | non-dev | BSD-3-Clause | LICENSE | `sha512-hS/0Wt3Ya043oKXs0sIxrMpKQITXhMLIrVAKKXi4gozGC9v7YRWVnXIZzjNPTO02M9BdxLCWqK1yRXgNziVyJQ==` |
| mcp | finalhandler | 2.1.1 | non-dev | MIT | LICENSE | `sha512-S8KoZgRZN+a5rNwqTxlZZePjT/4cnm0ROV70LedRHZ0p8u9fRID0hJUZQpkKLzro8LfmC8sx23bY6tVNxv8pQA==` |
| mcp | forwarded | 0.2.0 | non-dev | MIT | LICENSE | `sha512-buRG0fpBtRHSTCOASe6hD258tEubFoRLb4ZNA6NxMVHNw2gOcwHo9wyablzMzOA5z9xA9L1KNjk/Nt6MT9aYow==` |
| mcp | fresh | 2.0.0 | non-dev | MIT | LICENSE | `sha512-Rx/WycZ60HOaqLKAi6cHRKKI7zxWbJ31MhntmtwMoaTeF7XFH9hhBp8vITaMidfljRQ6eYWCKkaTK+ykVJHP2A==` |
| mcp | function-bind | 1.1.2 | non-dev | MIT | LICENSE | `sha512-7XHNxH7qX9xG5mIwxkhumTox/MIRNcOgDrxWsMt2pAr23WHp6MrRlN7FBSFpCpr+oVO0F744iUgR82nJMfG2SA==` |
| mcp | get-intrinsic | 1.3.0 | non-dev | MIT | LICENSE | `sha512-9fSjSaos/fRIVIp+xSJlE6lfwhES7LNtKaCBIamHsjr2na1BiABJPo0mOjjz8GJDURarmCPGqaiVg5mfjb98CQ==` |
| mcp | get-proto | 1.0.1 | non-dev | MIT | LICENSE | `sha512-sTSfBjoXBp89JvIKIefqw7U2CCebsc74kiY6awiGogKtoSGbgjYE/G/+l9sF3MWFPNc9IcoOC4ODfKHfxFmp0g==` |
| mcp | gopd | 1.2.0 | non-dev | MIT | LICENSE | `sha512-ZUKRh6/kUFoAiTAtTYPZJ3hw9wNxx+BIBOijnlG9PnrJsCcSjs1wyyD6vJpaYtgnzDrKYRSqf3OO6Rfa93xsRg==` |
| mcp | has-symbols | 1.1.0 | non-dev | MIT | LICENSE | `sha512-1cDNdwJ2Jaohmb3sg4OmKaMBwuC48sYni5HUw2DvsC8LjGTLK9h+eb1X6RyuOHe4hT0ULCW68iomhjUoKUqlPQ==` |
| mcp | hasown | 2.0.4 | non-dev | MIT | LICENSE | `sha512-T2UbfbBEF32wiepXIsMlTW9+dDYC6wMh/t/vYA4tuOMKqWz/n3vr1NFSxQiyP+zk2mXsoMA/i/7qV6LKut1t1A==` |
| mcp | hono | 4.13.23 | non-dev | MIT | LICENSE | `sha512-OS90dj7dcsftEEWCOef8jRbnHE5lbrOq0hNRqjSyPsOnaGZvvfof1KS05hQNb4kUOCfDq1mG3PmHoX37DMnHQg==` |
| mcp | http-errors | 2.0.1 | non-dev | MIT | LICENSE | `sha512-4FbRdAX+bSdmo4AUFuS0WNiPz8NgFt+r8ThgNWmlrjQjt1Q7ZR9+zTlce2859x4KSXrwIsaeTqDoKQmtP8pLmQ==` |
| mcp | iconv-lite | 0.7.3 | non-dev | MIT | LICENSE | `sha512-IKXpvIzjnC9XTAUbVBcMfGS0EPaIXtW6v+zr+RRp+hqULEpo0owZax6wyRwPOJbWbzjYspQwusTsfVr0ifh4uQ==` |
| mcp | inherits | 2.0.4 | non-dev | ISC | LICENSE | `sha512-k/vGaX4/Yla3WzyMCvTQOXYeIHvqOKtnqBduzTHpzpQZzAskKMhZ2K+EnBiSM9zGSoIFeMpXKxa4dYeZIQqewQ==` |
| mcp | ip-address | 10.7.7 | non-dev | MIT | LICENSE | `sha512-He15rAs4jip5AEAz7XM9L+S6Y8LBMIDj6YewbYuJfmDnOCKWb+3TLOGnHFBTAIW7wpm5ohtZ+Xyo5PEaG+O2vQ==` |
| mcp | ipaddr.js | 1.9.1 | non-dev | MIT | LICENSE | `sha512-0KI/607xoxSToH7GjN1FfSbLoU0+btTicjsQSWQlh/hZykN8KpmMf7uYwPW3R+akZ6R/w18ZlXSHBYXiYUPO3g==` |
| mcp | is-promise | 4.0.0 | non-dev | MIT | LICENSE | `sha512-hvpoI6korhJMnej285dSg6nu1+e6uxs7zG3BYAm5byqDsgJNWwxzM6z6iZiAgQR4TJ30JmBTOwqZUw3WlyH3AQ==` |
| mcp | isexe | 2.0.0 | non-dev | ISC | LICENSE | `sha512-RHxMLp9lnKHGHRng9QFhRCMbYAcVpn69smSGcq3f36xjgVVWThj4qqLbTLlq7Ssj8B+fIQ1EuCEGI2lKsyQeIw==` |
| mcp | jose | 6.2.18 | non-dev | MIT | LICENSE.md | `sha512-doV4thUwgkrycJH4yLeqwTGIIZphHl+pk7CPReuMIhYhncmgzdko85MaCG4YQFTxqMFr1/oEH32tZuKKovcDEg==` |
| mcp | json-schema-traverse | 1.0.0 | non-dev | MIT | LICENSE | `sha512-NM8/P9n3XjXhIZn1lLhkFaACTOURQXjWhV4BA/RnOv8xvgqtqpAX9IO4mRQxSx1Rlo4tqzeqb0sOlruaOy3dug==` |
| mcp | json-schema-typed | 8.0.2 | non-dev | BSD-2-Clause | LICENSE.md | `sha512-fQhoXdcvc3V28x7C7BMs4P5+kNlgUURe2jmUT1T//oBRMDrqy1QPelJimwZGo7Hg9VPV3EQV5Bnq4hbFy2vetA==` |
| mcp | math-intrinsics | 1.1.0 | non-dev | MIT | LICENSE | `sha512-/IXtbwEk5HTPyEwyKX6hGkYXxM9nbj64B+ilVJnC/R6B0pH5G4V3b0pVbL7DBj4tkhBAppbQUlf6F6Xl9LHu1g==` |
| mcp | media-typer | 1.1.1 | non-dev | MIT | LICENSE | `sha512-yz3xRaG20c6/BOzvYoDaGtPmGscs7YivItZEEqe6GbwNfHuxu9YNmvnEkMzKldAGY4/80pRcQRZSEnhquk9XuQ==` |
| mcp | merge-descriptors | 2.0.0 | non-dev | MIT | license | `sha512-Snk314V5ayFLhp3fkUREub6WtjBfPdCPY1Ln8/8munuLuiYhsABgBVWsozAG+MWMbVEvcdcpbi9R7ww22l9Q3g==` |
| mcp | mime-db | 1.54.0 | non-dev | MIT | LICENSE | `sha512-aU5EJuIN2WDemCcAp2vFBfp/m4EAhWJnUNSSw0ixs7/kXbd6Pg64EmwJkNdFhB8aWt1sH2CTXrLxo/iAGV3oPQ==` |
| mcp | mime-types | 3.0.2 | non-dev | MIT | LICENSE | `sha512-Lbgzdk0h4juoQ9fCKXW4by0UJqj+nOOrI9MJ1sSj4nI8aI2eo1qmvQEie4VD1glsS250n15LsWsYtCugiStS5A==` |
| mcp | ms | 2.1.3 | non-dev | MIT | license.md | `sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==` |
| mcp | negotiator | 1.1.0 | non-dev | MIT | LICENSE | `sha512-NMPBRMJgiQHjbd8phG3Vebdx4kZ1H121rbl5IkMqeOsahptB9BKo/d7oJ3zTXqTgagn2bWlNSXkh0QUGM31RYg==` |
| mcp | content-type | 2.1.0 | non-dev | MIT | LICENSE | `sha512-mj7UPXE0jaqaOsukNZRUEfEi2AcL7C/vwmwcHV0O97eO1E1pxBZuyjlZrx5seTaNBg1U6+o35wpa35Qfcc+7ag==` |
| mcp | object-assign | 4.1.1 | non-dev | MIT | license | `sha512-rJgTQnkUnH1sFw8yT6VSU3zD3sWmu6sZhIseY8VX+GRu3P6F7Fu+JNDoXfklElbLJSnc3FUQHVe4cU5hj+BcUg==` |
| mcp | object-inspect | 1.14.0 | non-dev | MIT | LICENSE | `sha512-IVgHNlp/jwQX271+Xzoq9LZNTWXxZK+cEOrGBOBxXNbn7fapnZ+Ts6TVMgNOuAezwG2wdtnMX97tTPK6VEnuOQ==` |
| mcp | on-finished | 2.4.2 | non-dev | MIT | LICENSE | `sha512-ATWUv387i+nLD49EiDoOft5scf32Vsdz3ktrQJG9bi7jRFmaXTssvyvj1EmeKVVgvesbqUtvQQvaS2TpTukAZQ==` |
| mcp | once | 1.4.0 | non-dev | ISC | LICENSE | `sha512-lNaJgI+2Q5URQBkccEKHTQOPaXdUxnZZElQTZY0MFUAuaEqe1E+Nyvgdz/aIyNi6Z9MzO5dv1H8n58/GELp3+w==` |
| mcp | parseurl | 1.3.3 | non-dev | MIT | LICENSE | `sha512-CiyeOxFT/JZyN5m0z9PfXw4SCBJ6Sygz1Dpl0wqjlhDEGGBP1GnsUVEL0p63hoG1fcj3fHynXi9NYO4nWOL+qQ==` |
| mcp | path-key | 3.1.1 | non-dev | MIT | license | `sha512-ojmeN0qd+y0jszEtoY48r0Peq5dwMEkIlCOu6Q5f41lfkswXuKtYrhgoTpLnyIcHm24Uhqx+5Tqm2InSwLhE6Q==` |
| mcp | path-to-regexp | 8.4.2 | non-dev | MIT | LICENSE | `sha512-qRcuIdP69NPm4qbACK+aDogI5CBDMi1jKe0ry5rSQJz8JVLsC7jV8XpiJjGRLLol3N+R5ihGYcrPLTno6pAdBA==` |
| mcp | pkce-challenge | 5.0.2 | non-dev | MIT | LICENSE | `sha512-vCc54+qyIfKC5e2UN28AZKElwqjLINgiIV3RKI8pDu93TjaAJoB3QrgMzEBouy8yOKsXVXdAinO1QArJf9x5WA==` |
| mcp | proxy-addr | 2.0.8 | non-dev | MIT | LICENSE | `sha512-5nnx0yGyVUcY6t9RnWcARWtwT9F1D8O9rt08htPvnd49W1IgZtmLkhu9WfMzQj1cFxjHIO6connUNVW5k7AVyQ==` |
| mcp | qs | 6.17.1 | non-dev | BSD-3-Clause | LICENSE.md | `sha512-jd3COkaKVgGUW+ZHyEHCG9bH7RoaaiWuMgzsIBjUMVjLAaWGWpoUAVwljVvBHxRu/2qEHnadLGZrkutYUBPQJA==` |
| mcp | range-parser | 1.3.0 | non-dev | MIT | LICENSE | `sha512-hek2mFQpPuI4E1BBKrSto+BU3e3x4xuarsbiwr3+lf7p44juvFMV0XFWQAP3xUyqXA4RrXLIoaSUGbSt056ZMw==` |
| mcp | raw-body | 3.0.2 | non-dev | MIT | LICENSE | `sha512-K5zQjDllxWkf7Z5xJdV0/B0WTNqx6vxG70zJE4N0kBs4LovmEYWJzQGxC9bS9RAKu3bgM40lrd5zoLJ12MQ5BA==` |
| mcp | require-from-string | 2.0.2 | non-dev | MIT | license | `sha512-Xf0nWe6RseziFMu+Ap9biiUbmplq6S9/p+7w7YXP/JBHhrUDDUhwa+vANyubuqfZWTveU//DYVGsDG7RKL/vEw==` |
| mcp | router | 2.3.0 | non-dev | MIT | LICENSE | `sha512-bpowRfGjEPe8t9R6fJIzhwmyCGAXwKvxBUsgJm+bJukwdcWmUXbMo7p22w7aYmQBPQTUMNqMV39YX0kMou3z8w==` |
| mcp | safer-buffer | 2.1.2 | non-dev | MIT | LICENSE | `sha512-YZo3K82SD7Riyi0E1EQPojLz7kpepnSQI9IyPbHHg1XXXevb5dJI7tpyN2ADxGcQbHG7vcyRHk0cbwqcQriUtg==` |
| mcp | send | 1.2.1 | non-dev | MIT | LICENSE | `sha512-1gnZf7DFcoIcajTjTwjwuDjzuz4PPcY2StKPlsGAQ1+YH20IRVrBaXSWmdjowTJ6u8Rc01PoYOGHXfP1mYcZNQ==` |
| mcp | serve-static | 2.2.1 | non-dev | MIT | LICENSE | `sha512-xRXBn0pPqQTVQiC8wyQrKs2MOlX24zQ0POGaj0kultvoOCstBQM5yvOhAVSUwOMjQtTvsPWoNCHfPGwaaQJhTw==` |
| mcp | setprototypeof | 1.2.0 | non-dev | ISC | LICENSE | `sha512-E5LDX7Wrp85Kil5bhZv46j8jOeboKq5JMmYM3gVGdGH8xFpPWXUMsNrlODCrkoxMEeNi/XZIwuRvY4XNwYMJpw==` |
| mcp | shebang-command | 2.0.0 | non-dev | MIT | license | `sha512-kHxr2zZpYtdmrN1qDjrrX/Z1rR1kG8Dx+gkpK1G4eXmvXswmcE1hTWBWYUzlraYw1/yZp6YuDY77YtvbN0dmDA==` |
| mcp | shebang-regex | 3.0.0 | non-dev | MIT | license | `sha512-7++dFhtcx3353uBaq8DDR4NuxBetBzC7ZQOhmTQInHEd6bSrXdiEyzCvG07Z44UYdLShWUyXt5M/yhz8ekcb1A==` |
| mcp | side-channel | 1.1.1 | non-dev | MIT | LICENSE | `sha512-6x6dK6zJdpTzF4sQeNYxwtvBzf6Eg4GtlesS94HOvTudUeyK2WXAaIfmDgsyslYrRBeFIlsi54AYsFGUuhmvrQ==` |
| mcp | side-channel-list | 1.0.1 | non-dev | MIT | LICENSE | `sha512-mjn/0bi/oUURjc5Xl7IaWi/OJJJumuoJFQJfDDyO46+hBWsfaVM65TBHq2eoZBhzl9EchxOijpkbRC8SVBQU0w==` |
| mcp | side-channel-map | 1.0.1 | non-dev | MIT | LICENSE | `sha512-VCjCNfgMsby3tTdo02nbjtM/ewra6jPHmpThenkTYh8pG9ucZ/1P8So4u4FGBek/BjpOVsDCMoLA/iuBKIFXRA==` |
| mcp | side-channel-weakmap | 1.0.2 | non-dev | MIT | LICENSE | `sha512-WPS/HvHQTYnHisLo9McqBHOJk2FkHO/tlpvldyrnem4aeQp4hai3gythswg6p01oSoTl58rcpiFAjF2br2Ak2A==` |
| mcp | statuses | 2.0.2 | non-dev | MIT | LICENSE | `sha512-DvEy55V3DB7uknRo+4iOGT5fP1slR8wQohVdknigZPMpMstaKJQWhwiYBACJE3Ul2pTnATihhBYnRhZQHGBiRw==` |
| mcp | toidentifier | 1.0.1 | non-dev | MIT | LICENSE | `sha512-o5sSPKEkg/DIQNmH43V0/uerLrpzVedkUh8tGNvaeXpfpuwjKenlSox/2O/BTlZUtEe+JG7s5YhEz608PlAHRA==` |
| mcp | type-is | 2.1.0 | non-dev | MIT | LICENSE | `sha512-faYHw0anBbc/kWF3zFTEnxSFOAGUX9GFbOBthvDdLsIlEoWOFOtS0zgCiQYwIskL9iGXZL3kAXD8OoZ4GmMATA==` |
| mcp | content-type | 2.1.0 | non-dev | MIT | LICENSE | `sha512-mj7UPXE0jaqaOsukNZRUEfEi2AcL7C/vwmwcHV0O97eO1E1pxBZuyjlZrx5seTaNBg1U6+o35wpa35Qfcc+7ag==` |
| mcp | unpipe | 1.0.0 | non-dev | MIT | LICENSE | `sha512-pjy2bYhSsufwWlKwPc+l3cN7+wuJlK6uz0YdJEOlQDbl6jo/YlPi4mb8agUkVC8BF7V8NuzeyPNqRksA3hztKQ==` |
| mcp | vary | 1.1.2 | non-dev | MIT | LICENSE | `sha512-BNGbWLfd0eUPabhkXUVm0j8uuvREyTh5ovRa/dyow/BqAbZJyC+5fU+IzQOzmAKzYqYRAISoRhdQr3eIZ/PXqg==` |
| mcp | which | 2.0.2 | non-dev | ISC | LICENSE | `sha512-BLI3Tl1TW3Pvl70l3yq3Y64i+awpwXqsGBYWkkqMtnbXgrMD+yj7rhW0kuEDxzJaYXGjEW5ogapKNMEKNMjibA==` |
| mcp | wrappy | 1.0.2 | non-dev | ISC | LICENSE | `sha512-l4Sp/DRseor9wL6EvV2+TuQn63dMkPjZ/sp9XkghTEbV9KlPS1xUsZ3u7/IQO4wxtcFB4bgpQPRcR3QCvezPcQ==` |
| mcp | zod | 4.6.7 | non-dev | MIT | LICENSE | `sha512-g8W2D2kU6a8untc053fX1uVBKzM7yqAxW/3zwk83+6RyF2+SKOuV+c0wBDhUwzV1PaGapmZH+rmcUzPf+3CGwg==` |
| mcp | zod-to-json-schema | 3.25.2 | non-dev | ISC | LICENSE | `sha512-O/PgfnpT1xKSDeQYSCfRI5Gy3hPf91mKVDuYLUHZJMiDFptvP41MSnWofm8dnCm0256ZNfZIM7DSzuSMAFnjHA==` |

## Release qualification remaining

This inventory includes lock entries rather than a resolved runtime artifact graph. Playwright package notices do not qualify separately downloaded Chromium/browser binaries, codecs, system libraries, Rust or native binaries. Collect required original texts and copyright notices for each actual distribution target and verify the release artifact. Existing product and third-party rights remain unchanged. See [Rust dependency review](LICENSE-2.0-DEPENDENCY-AUDIT.md).
