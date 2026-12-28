# AI14 owner meaning-review sample (q8_0)

Review validator-passing outputs only for meaning preservation. Placeholders are opaque entities; the required check is whether the output keeps the same relationships, polarity, counts, actors, and caveats as the input. Mark any meaning-wrong row exactly; do not judge style or whether the wording is a clever paraphrase.

Rows are stratified across all five card groups where passes exist. Selected rows: 30.

## 1. eval-001 / PB-R01 / rules_policy

- meaning preserved? `[ ] yes  [ ] no`
- input: The rule X1 has not matched any traffic for X2 days. Rules nobody uses make the list harder to read and can hide mistakes. It may be left over from an app or service you no longer use.
- output: The rule X1 has not matched any traffic for X2 days. Rules nobody uses make the list harder to read and can hide mistakes. It may be left over from an app or service you no longer use.

## 2. eval-007 / PB-R18 / rules_policy

- meaning preserved? `[ ] yes  [ ] no`
- input: The firewall reports this warning: X1. Warnings often mean part of the ruleset, platform backend, or evidence path is degraded. The exact text decides how important it is.
- output: The firewall reports this warning: X1. Warnings often mean part of the ruleset, platform backend, or evidence path is degraded. The exact text decides how important it is.

## 3. eval-002 / PB-R03 / rules_policy

- meaning preserved? `[ ] yes  [ ] no`
- input: The rule X1 never takes effect because X2 matches the same traffic first. You may think X1 protects or allows something, but it does not. This is a common source of surprises.
- output: The rule X1 never takes effect because X2 matches the same traffic first. You may think X1 protects or allows something, but it does not. This is a common source of surprises.

## 4. eval-008 / PB-R23 / rules_policy

- meaning preserved? `[ ] yes  [ ] no`
- input: DNS-bypass protection is enabled, but it is not currently active. The feature is deliberately strict about resolver ownership. An inactive state usually means system DNS cannot be verified, not that bypasses are being stopped.
- output: DNS-bypass protection is enabled, but it is not currently active. The feature is deliberately strict about resolver ownership. An inactive state usually means system DNS cannot be verified, not that bypasses are being stopped.

## 5. eval-003 / PB-R05 / rules_policy

- meaning preserved? `[ ] yes  [ ] no`
- input: Port X1 accepts connections from every network this computer is on. Any device on those networks, including public Wi-Fi, can try to reach this service. Services can have bugs or weak logins.
- output: Port X1 accepts connections from every network this computer is on. Any device on those networks, including public Wi-Fi, can try to reach this service. Services can have bugs or weak logins.

## 6. eval-009 / PB-R31 / rules_policy

- meaning preserved? `[ ] yes  [ ] no`
- input: The rule X1 allows X2 by path without pinning the executable content. If the file at that path is replaced, the rule can apply to different code. A hash pin makes the exception exact where the platform supports it.
- output: The rule X1 allows X2 by path without pinning the executable content. If the file at that path is replaced, the rule can apply to different code. A hash pin makes the exception exact where the platform supports it.

## 7. eval-015 / PB-T05 / threats_scorecard

- meaning preserved? `[ ] yes  [ ] no`
- input: X1 connected to X2 for the first time. New programs sometimes call home right after install. Some are harmless updates. Others send data you did not expect.
- output: X1 connected to X2 for the first time. New programs sometimes call home right after installing. Some are harmless updates. Others send data you did not expect.

## 8. eval-019 / PB-T14 / threats_scorecard

- meaning preserved? `[ ] yes  [ ] no`
- input: X1 uses a port linked to malware activity. The port association is a warning rather than proof, but it deserves attention because legitimate use is uncommon. The attention score is X2.
- output: X1 uses a port linked to malware activity. The port association is a warning rather than proof, but it deserves attention because legitimate use is uncommon. The attention score is X2.

## 9. eval-016 / PB-T08 / threats_scorecard

- meaning preserved? `[ ] yes  [ ] no`
- input: X1 is now contacting X2, which it did not use before. Apps change servers when they update. A new destination can also mean that the app, or a library inside it, changed in an unexpected way.
- output: X1 is now contacting X2, which it did not use before. Apps change servers when they update. A new destination can also mean that the app, or a library inside it, changed in an unexpected way.

## 10. eval-020 / PB-T18 / threats_scorecard

- meaning preserved? `[ ] yes  [ ] no`
- input: The country in X1 is new in the local baseline of the application. Country evidence is approximate and often reflects content delivery networks. It is a prompt to review, not a location accusation. The attention score is X2.
- output: The country in X1 is new in the local baseline of the application. Country evidence is approximate and often reflects content delivery networks. It is a prompt to review, not a location accusation. The attention score is X2.

## 11. eval-017 / PB-T10 / threats_scorecard

- meaning preserved? `[ ] yes  [ ] no`
- input: X1, which is on the list X2, tried X3 times to connect to this computer. Listed addresses are often scanners or attack servers. Your firewall stopped the attempts, but repeated tries mean this computer is on the target list of someone.
- output: X1 is on the list of X2 and tried X3 times to connect to this computer. Listed addresses are often scanners or attack servers. Your firewall stopped the attempts, but repeated tries mean this computer is on the target list of someone.

## 12. eval-023 / PB-T30 / threats_scorecard

- meaning preserved? `[ ] yes  [ ] no`
- input: A blocked X1 connection to X2 has no process identity. Without process identity, the Assistant cannot honestly say which app caused or received the traffic.
- output: A blocked X1 connection to X2 has no process identity. Without process identity, the Assistant cannot honestly say which app caused or received the traffic.

## 13. eval-025 / PB-D01 / dns_adblock

- meaning preserved? `[ ] yes  [ ] no`
- input: The list X1 was last updated X2 days ago. New ad and tracking domains appear every day. An old list misses them.
- output: The list X1 was last updated X2 days ago. New ad and tracking domains appear every day. An old list misses them.

## 14. eval-031 / PB-D10 / dns_adblock

- meaning preserved? `[ ] yes  [ ] no`
- input: DNS filtering reports this error: X1. Resolver errors can affect every lookup, filtering update, or encrypted upstream connection depending on the exact message.
- output: DNS filtering reports this error: X1. Resolver errors can affect every lookup, filtering update, or encrypted upstream connection depending on the exact message.

## 15. eval-026 / PB-D02 / dns_adblock

- meaning preserved? `[ ] yes  [ ] no`
- input: The list X1 could not be updated X2 times in a row. The reason was: X3. The list may have moved, the address may be wrong, or the network blocks it. Until it is fixed, the list gets older.
- output: The list X1 could not be updated X2 times in a row. The reason was: X3. The list may have moved, the address may be wrong, or the network blocks it. Until it is fixed, the list gets older.

## 16. eval-032 / PB-D13 / dns_adblock

- meaning preserved? `[ ] yes  [ ] no`
- input: Encrypted DNS has recorded X1 upstream failures since the daemon started counting them. The counter is cumulative rather than a current-outage proof. Repeated growth still helps spot unreliable upstreams.
- output: Encrypted DNS has recorded X1 upstream failures since the daemon started counting them. The counter is cumulative rather than a current-outage proof. Repeated growth still helps spot unreliable upstreams.

## 17. eval-027 / PB-D03 / dns_adblock

- meaning preserved? `[ ] yes  [ ] no`
- input: X1 was blocked X2 times in X3 hours. A lot of blocks means something keeps asking for it. That can be a tracker, an ad network, or a program that does not work without it.
- output: X1 was blocked X2 times in X3 hours. A lot of blocks means something keeps asking for it. That can be a tracker, an ad network, or a program that does not work without it.

## 18. eval-033 / PB-D16 / dns_adblock

- meaning preserved? `[ ] yes  [ ] no`
- input: DNS query logging is in X1 mode rather than full mode. Reduced logging improves privacy but limits the evidence available for review, troubleshooting, and Assistant findings.
- output: DNS query logging is in X1 mode rather than full mode. Reduced logging improves privacy but limits the evidence available for review, troubleshooting, and Assistant findings.

## 19. eval-037 / PB-N01 / network

- meaning preserved? `[ ] yes  [ ] no`
- input: A new device appeared: X1 at X2, made by X3. You may know it, such as a new phone or TV, or not. Unknown devices on your network can see or reach other devices.
- output: A new device appeared: X1 at X2, made by X3. You may know it, such as a new phone or TV, or not. Unknown devices on your network can see or reach other devices.

## 20. eval-042 / PB-N06 / network

- meaning preserved? `[ ] yes  [ ] no`
- input: The gateway X1 has no meaningful vendor evidence for MAC X2. Vendor absence is common and not a threat by itself, but it reduces confidence in automatic device identification.
- output: The gateway X1 has no meaningful vendor evidence for MAC X2. Vendor absence is common and not a threat by itself, but it reduces confidence in automatic device identification.

## 21. eval-038 / PB-N02 / network

- meaning preserved? `[ ] yes  [ ] no`
- input: X1 has X2 open service ports. Each open service can be a way in. Printers and cameras often have more open than needed.
- output: X1 has X2 open service ports. Each open service can be a way in. Printers and cameras often have more open than needed.

## 22. eval-043 / PB-N10 / network

- meaning preserved? `[ ] yes  [ ] no`
- input: The online device X1 at X2 has no MAC evidence. Without link-layer evidence, inventory identity depends more heavily on a reusable network address.
- output: The online device X1 at X2 has no MAC evidence. Without link-layer evidence, inventory identity depends more heavily on a reusable network address.

## 23. eval-039 / PB-N03 / network

- meaning preserved? `[ ] yes  [ ] no`
- input: X1 sends its traffic through this computer, but you did not add it as a managed device. Traffic from devices that are not managed does not follow your device rules.
- output: X1 sends its traffic through this computer, but you did not add it as a managed device. Traffic from devices that are not managed does not follow your device rules.

## 24. eval-044 / PB-N14 / network

- meaning preserved? `[ ] yes  [ ] no`
- input: The devices X1 and X2 both use the hostname X3. Shared names can be harmless defaults, but they make identification and rule review harder. They can also appear in spoofing or misconfiguration scenarios.
- output: The devices X1 and X2 both use the hostname X3. Shared names can be harmless defaults, but they make identification and rule review harder. They can also appear in spoofing or misconfiguration scenarios.

## 25. eval-049 / PB-L01 / tls_inspection

- meaning preserved? `[ ] yes  [ ] no`
- input: TLS inspection has been on since X1, but the local certificate is not trusted by this computer. Sites will show certificate errors, and apps may refuse to connect. People often click through these warnings, which is a bad habit.
- output: TLS inspection has been on since X1, but the local certificate is not trusted by this computer. Sites will show certificate errors, and apps may refuse to connect. People often click through these warnings, which is a bad habit.

## 26. eval-052 / PB-L04 / tls_inspection

- meaning preserved? `[ ] yes  [ ] no`
- input: TLS inspection is enabled, but its implementation is unavailable. The setting cannot inspect or block TLS traffic in this state. It should be treated as unavailable rather than partially protective.
- output: TLS inspection is enabled, but its implementation is unavailable. The setting cannot inspect or block TLS traffic in this state. It should be treated as unavailable rather than partially protective.

## 27. eval-050 / PB-L02 / tls_inspection

- meaning preserved? `[ ] yes  [ ] no`
- input: TLS inspection is reading traffic to X1, which is in the category X2. Inspection decrypts the traffic on this computer. For private sites, that creates a place where private data can be seen or leaked.
- output: TLS inspection is reading traffic to X1, which is in the category X2. Inspection decrypts the traffic on this computer. For private sites, that creates a place where private data can be seen or leaked.

## 28. eval-053 / PB-L05 / tls_inspection

- meaning preserved? `[ ] yes  [ ] no`
- input: TLS inspection is enabled, but the local TLS proxy is not running. Explicit proxy inspection and related flows cannot use the configured inspection pipeline while the proxy is stopped.
- output: TLS inspection is enabled, but the local TLS proxy is not running. Explicit proxy inspection and related flows cannot use the configured inspection pipeline while the proxy is stopped.

## 29. eval-054 / PB-L06 / tls_inspection

- meaning preserved? `[ ] yes  [ ] no`
- input: TLS inspection is enabled, but its local certificate authority is missing. The proxy cannot generate trusted site certificates without the local CA, so inspected connections cannot be established correctly.
- output: TLS inspection is enabled, but its local certificate authority is missing. The proxy cannot generate trusted site certificates without the local CA, so inspected connections cannot be established correctly.

## 30. eval-055 / PB-L07 / tls_inspection

- meaning preserved? `[ ] yes  [ ] no`
- input: The local TLS certificate authority expired X1 days ago. An expired CA cannot provide valid inspected-site certificates. Inspection can fail even though the feature remains enabled.
- output: The local TLS certificate authority expired X1 days ago. An expired CA cannot provide valid inspected-site certificates. Inspection can fail even though the feature remains enabled.

