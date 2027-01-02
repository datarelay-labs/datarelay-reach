# DataRelay Reach — Optional native operation inventory — Rev20

## O-18 — Candidate prioritization
First review P0 data/query/ATH execution and result/history candidates, then P0 Alert/Case; review P1 configuration when needed for a complete repeatable workflow, and P2 only when justified. No candidate promotion without exact-build native behavior and effect/identity/semantic evidence. Browser-first for infrequent settings, no blind fallback on denial. See NATIVE_API_SCOPE.md.

## O-17 — Candidate migration policy
The owner authorizes API development in parallel now; older timing restrictions are superseded. Inventory is evidence, not executable authority. Review each candidate for domain workflow necessity, native authorization, actual build semantics, input/output/effect and read-back before promotion; reject obsolete or duplicate candidates instead of automatically promoting all 32. Unreviewed candidates cannot be invoked. Use the common engine, not new branches in the legacy evaluator.

The generic browser does not depend on a product-specific API catalog. Current optional Stellar Cyber operations are exposed only when supported by runtime discovery and native authorization. Source of truth: poc/mcp/public_native_operations.mjs and catalog_registry.mjs. poc/mcp/discovered_catalog.json is discovery evidence only; poc/browser/operation_catalog.json is PoC metadata, not production exposure authority. Do not promote private candidates, enumerate new routes or expand product-specific API coverage for initial browser qualification (O-05). Existing exposed supported operations retain separate regression and applicable actual public-surface verification.

The following inventory describes retained source-backed operation groups; exact availability, schema, scope and verification status must be checked against current code and actual discovery. No claim of real-DP PASS from existence.

| Trusted guard | Browser proof callback | Central exposure |
|---|---|---|
| `allowSystemTimezoneUpdate` | `updateSystemTimezone` | Not publicly exposed (candidate only) |
| `allowOrganizationAiSettings` | `updateOrganizationAiSetting` | Not publicly exposed (candidate only) |
| `allowDhcpUpdate` | `updateDhcpLease` | `system.dhcp_lease_period.update` |
| `allowSavedQueryRename` | `renameSavedQuery` | `query.saved.rename` |
| `allowSavedQueryCreate` | `createSavedQuery` | `query.saved.create` |
| `allowDashboardCreate` | `createDashboard` | `dashboard.custom.create` |
| `allowDashboardRename` | `renameDashboard` | `dashboard.custom.rename` |
| `allowDashboardMove` | `moveDashboardChart` | Not publicly exposed (candidate only) |
| `allowCounterChartCreate` | `createCounterChart` | `chart.counter.create` |
| `allowTextChartCreate` | `createTextChart` | `chart.text.create` |
| `allowViewFilterClone` | `cloneViewFilter` | `alert.view_filter.clone` |
| `allowViewFilterRename` | `renameViewFilter` | `alert.view_filter.rename` |
| `allowAthCreate` | `createAthDefinition` | `ath.definition.create` |
| `allowAthManualRun` | `runAthManual` | Not publicly exposed (candidate only) |
| `allowAthSchedule` | `updateAthSchedule` | `ath.definition.schedule` |
| `allowSensorAssignment` | `assignSensorProfile` | `sensor.profile.assign` |
| `allowSensorProfileCreate` | `createSensorProfile` | `sensor.profile.create` |
| `allowSensorProfileClone` | `cloneSensorProfile` | `sensor.profile.clone` |
| `allowWatchlistCreate` | `createWatchlist` | `watchlist.create` |
| `allowWatchlistRename` | `renameWatchlist` | `watchlist.rename` |
| `allowWatchlistValuesUpdate` | `updateWatchlistValues` | `watchlist.values.add`, `watchlist.values.remove` (delta form; the full-replace form stays private) |
| `allowReceiverEndpointUpdate` | `updateReceiverEndpoint` | Not publicly exposed (candidate only) |
| `allowReceiverCreate` | `createReceiver` | Not publicly exposed (candidate only) |
| `allowLogSourceCreate` | `createLogSource` | `log_source.create` |
| `allowTipFeedEnable` | `enableTipFeed` | Not publicly exposed (candidate only) |
| `allowAssetTagsUpdate` | `updateAssetTags` | `asset.tags.update` |
| `allowLogSourceMetadataUpdate` | `updateLogSourceMetadata` | Not publicly exposed (candidate only) |
| `allowLogSourceAddressesAdd` | `addLogSourceAddresses` | Not publicly exposed (candidate only) |
| `allowLogSourceParserUpdate` | `updateLogSourceParser` | `log_source.parser.update` |
| `allowRecipientTimezoneUpdate` | `updateRecipientTimezone` | Not publicly exposed (candidate only) |
| `allowEmailRecipientCreate` | `createEmailRecipient` | Not publicly exposed (candidate only) |
| `allowSensorLogFiltersUpdate` | `updateSensorLogFilters` | Not publicly exposed (candidate only) |
| `allowSensorBufferUpdate` | `updateSensorBuffers` | Not publicly exposed (candidate only) |
| `allowSensorTrafficFilter` | `updateSensorTrafficFilter` | Not publicly exposed (candidate only) |
| `allowSensorNetworkTuning` | `updateSensorNetworkTuning` | Not publicly exposed (candidate only) |
| `allowSensorLogForwarderUpdate` | `updateSensorLogForwarder` | Not publicly exposed (candidate only) |
| `allowSensorIdsNetworks` | `updateSensorIdsNetworks` | `sensor.ids.networks.update` |
| `allowAlertSuppressionUpdate` | `updateAlertSuppression` | Not publicly exposed (candidate only) |
| `allowDetectionTenantAssignment` | `assignDetectionProfile` | Not publicly exposed (candidate only) |
| `allowDetectionProfileCreate` | `createDetectionProfile` | `detection.profile.create` |
| `allowDetectionProfileRename` | `renameDetectionProfile` | `detection.profile.rename` |
| `allowDetectionPreferenceUpdate` | `updateDetectionPreference` | `detection.preference.update` |
| `allowTrafficGroupCreate` | `createTrafficGroup` | `traffic.group.create` |
| `allowTrafficGroupUpdate` | `updateTrafficGroup` | `traffic.group.update` |
| `allowTrafficApplicationUpdate` | `updateTrafficApplication` | `traffic.application.update` |
| `allowTrafficApplicationCreate` | `createTrafficApplication` | `traffic.application.create` |
| `allowApprovedParserActivate` | `activateApprovedParser` | Not publicly exposed (candidate only) |
| `allowBuiltinParserActivate` | `activateBuiltinParser` | `parser.builtin.activate` |
| `allowAutoTriageRename` | `renameAutoTriage` | `auto_triage.rename` |
| `allowSystemRuleDescriptionUpdate` | `updateSystemRuleDescription` | Not publicly exposed (candidate only) |
| `allowClusterHealthRuleCreate` | `createClusterHealthRule` | Not publicly exposed (candidate only) |
| `allowLogFilterRename` | `renameLogFilter` | `log_filter.rename` |
| `allowLogFilterCreate` | `createLogFilter` | `log_filter.create` |
| `allowAdConnectorTest` | `testAdConnector` | Not publicly exposed (candidate only) |
| `allowCaseCreate` | `createCase` | `case.create` |
| `allowCaseCommentUpdate` | `updateCaseComment` | `case.comment.update` |
| `allowCaseCommentCreate` | `createCaseComment` | `case.comment.create` |
| `allowCaseStatusUpdate` | `updateCaseStatus` | `case.status.update` |
| `allowCaseRename` | `renameCase` | `case.rename` |
| `allowAdIntervalUpdate` | `updateAdInterval` | `connector.ad.interval.update` |
| `allowConnectorFiltersUpdate` | `updateConnectorFilters` | Not publicly exposed (candidate only) |
| `allowConnectorActivate` | `activateConnector` | Not publicly exposed (candidate only) |
| `allowNotificationFlagUpdate` | `updateNotificationFlag` | Not publicly exposed (candidate only) |
| `allowNotificationRecipientsUpdate` | `updateNotificationRecipients` | Not publicly exposed (candidate only) |
| `allowPrivateIpAdd` | `addPrivateIpRanges` | `enrichment.private_ip.add` |
| `allowDnsTrackingAdd` | `addDnsTrackingDomains` | `enrichment.dns_tracking.add` |
| `allowCustomGeoCreate` | `createCustomGeoOverride` | `enrichment.custom_geo.create` |
| `allowCustomGeoUpdate` | `updateCustomGeoCoordinates` | `enrichment.custom_geo.coordinates.update` |
| `reportDestinations.length` | `changeReportScheduleDay` | Not publicly exposed (candidate only) |
| `reportDestinations.length` | `rescheduleReport` | Not publicly exposed (candidate only) |
| `reportDestinations.length` | `createReportSchedule` | Not publicly exposed (candidate only) |
| `packetReceivers.length` | `updateSensorForwarding` | Not publicly exposed (candidate only) |
| `parserDraftApprovals.length` | `saveParserDraft` | Not publicly exposed (candidate only) |
| `parserDraftApprovals.length` | `finalizeParserDraft` | Not publicly exposed (candidate only) |

Existing private candidates remain out of scope unless later explicitly promoted. Verify existing supported API behavior through affected regression and applicable actual gates.
