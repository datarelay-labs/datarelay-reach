# Private Native candidate inventory

> Rev19 (2026-12-05): current commands/verified capabilities and prior research remain implementation evidence. Single-site binding, fixed idle logout, product-specific API requirements and earlier transport choices are historical implementation limitations, not future product requirements. The authentication-only viewer is retained by owner amendment: one initial hand-back, then AI-exclusive browser; no repeated takeover. First acceptance includes a real external-IdP SSO app among the two non-Stellar apps. Final technology selection is in DESIGN; current commands and past evidence are unchanged. For current scope and priorities see [PROJECT_CHARTER](PROJECT_CHARTER.md) and [ROADMAP](ROADMAP.md). Existing service safeguards and verification authority remain.


This snapshot lists the operation guards in the Node browser proof. A listed candidate is not a public operation or proof of live support. Each promotion requires a reviewed product version, exact input and output, authorization and effect checks, native readback, timeout handling, and evidence in the central dispatcher. The public [Native operations matrix](NATIVE_OPERATIONS.md) records the promoted contracts. The other guarded callbacks remain private.

| Trusted guard | Browser proof callback | Central exposure |
|---|---|---|
| `allowSystemTimezoneUpdate` | `updateSystemTimezone` | Private candidate |
| `allowOrganizationAiSettings` | `updateOrganizationAiSetting` | Private candidate |
| `allowDhcpUpdate` | `updateDhcpLease` | `system.dhcp_lease_period.update` |
| `allowSavedQueryRename` | `renameSavedQuery` | `query.saved.rename` |
| `allowSavedQueryCreate` | `createSavedQuery` | `query.saved.create` |
| `allowDashboardCreate` | `createDashboard` | `dashboard.custom.create` |
| `allowDashboardRename` | `renameDashboard` | `dashboard.custom.rename` |
| `allowDashboardMove` | `moveDashboardChart` | Private candidate |
| `allowCounterChartCreate` | `createCounterChart` | `chart.counter.create` |
| `allowTextChartCreate` | `createTextChart` | `chart.text.create` |
| `allowViewFilterClone` | `cloneViewFilter` | `alert.view_filter.clone` |
| `allowViewFilterRename` | `renameViewFilter` | `alert.view_filter.rename` |
| `allowAthCreate` | `createAthDefinition` | `ath.definition.create` |
| `allowAthManualRun` | `runAthManual` | Private candidate |
| `allowAthSchedule` | `updateAthSchedule` | `ath.definition.schedule` |
| `allowSensorAssignment` | `assignSensorProfile` | `sensor.profile.assign` |
| `allowSensorProfileCreate` | `createSensorProfile` | `sensor.profile.create` |
| `allowSensorProfileClone` | `cloneSensorProfile` | `sensor.profile.clone` |
| `allowWatchlistCreate` | `createWatchlist` | `watchlist.create` |
| `allowWatchlistRename` | `renameWatchlist` | `watchlist.rename` |
| `allowWatchlistValuesUpdate` | `updateWatchlistValues` | `watchlist.values.add`, `watchlist.values.remove` (delta form; the full-replace form stays private) |
| `allowReceiverEndpointUpdate` | `updateReceiverEndpoint` | Private candidate |
| `allowReceiverCreate` | `createReceiver` | Private candidate |
| `allowLogSourceCreate` | `createLogSource` | `log_source.create` |
| `allowTipFeedEnable` | `enableTipFeed` | Private candidate |
| `allowAssetTagsUpdate` | `updateAssetTags` | `asset.tags.update` |
| `allowLogSourceMetadataUpdate` | `updateLogSourceMetadata` | Private candidate |
| `allowLogSourceAddressesAdd` | `addLogSourceAddresses` | Private candidate |
| `allowLogSourceParserUpdate` | `updateLogSourceParser` | `log_source.parser.update` |
| `allowRecipientTimezoneUpdate` | `updateRecipientTimezone` | Private candidate |
| `allowEmailRecipientCreate` | `createEmailRecipient` | Private candidate |
| `allowSensorLogFiltersUpdate` | `updateSensorLogFilters` | Private candidate |
| `allowSensorBufferUpdate` | `updateSensorBuffers` | Private candidate |
| `allowSensorTrafficFilter` | `updateSensorTrafficFilter` | Private candidate |
| `allowSensorNetworkTuning` | `updateSensorNetworkTuning` | Private candidate |
| `allowSensorLogForwarderUpdate` | `updateSensorLogForwarder` | Private candidate |
| `allowSensorIdsNetworks` | `updateSensorIdsNetworks` | `sensor.ids.networks.update` |
| `allowAlertSuppressionUpdate` | `updateAlertSuppression` | Private candidate |
| `allowDetectionTenantAssignment` | `assignDetectionProfile` | Private candidate |
| `allowDetectionProfileCreate` | `createDetectionProfile` | `detection.profile.create` |
| `allowDetectionProfileRename` | `renameDetectionProfile` | `detection.profile.rename` |
| `allowDetectionPreferenceUpdate` | `updateDetectionPreference` | `detection.preference.update` |
| `allowTrafficGroupCreate` | `createTrafficGroup` | `traffic.group.create` |
| `allowTrafficGroupUpdate` | `updateTrafficGroup` | `traffic.group.update` |
| `allowTrafficApplicationUpdate` | `updateTrafficApplication` | `traffic.application.update` |
| `allowTrafficApplicationCreate` | `createTrafficApplication` | `traffic.application.create` |
| `allowApprovedParserActivate` | `activateApprovedParser` | Private candidate |
| `allowBuiltinParserActivate` | `activateBuiltinParser` | `parser.builtin.activate` |
| `allowAutoTriageRename` | `renameAutoTriage` | `auto_triage.rename` |
| `allowSystemRuleDescriptionUpdate` | `updateSystemRuleDescription` | Private candidate |
| `allowClusterHealthRuleCreate` | `createClusterHealthRule` | Private candidate |
| `allowLogFilterRename` | `renameLogFilter` | `log_filter.rename` |
| `allowLogFilterCreate` | `createLogFilter` | `log_filter.create` |
| `allowAdConnectorTest` | `testAdConnector` | Private candidate |
| `allowCaseCreate` | `createCase` | `case.create` |
| `allowCaseCommentUpdate` | `updateCaseComment` | `case.comment.update` |
| `allowCaseCommentCreate` | `createCaseComment` | `case.comment.create` |
| `allowCaseStatusUpdate` | `updateCaseStatus` | `case.status.update` |
| `allowCaseRename` | `renameCase` | `case.rename` |
| `allowAdIntervalUpdate` | `updateAdInterval` | `connector.ad.interval.update` |
| `allowConnectorFiltersUpdate` | `updateConnectorFilters` | Private candidate |
| `allowConnectorActivate` | `activateConnector` | Private candidate |
| `allowNotificationFlagUpdate` | `updateNotificationFlag` | Private candidate |
| `allowNotificationRecipientsUpdate` | `updateNotificationRecipients` | Private candidate |
| `allowPrivateIpAdd` | `addPrivateIpRanges` | `enrichment.private_ip.add` |
| `allowDnsTrackingAdd` | `addDnsTrackingDomains` | `enrichment.dns_tracking.add` |
| `allowCustomGeoCreate` | `createCustomGeoOverride` | `enrichment.custom_geo.create` |
| `allowCustomGeoUpdate` | `updateCustomGeoCoordinates` | `enrichment.custom_geo.coordinates.update` |
| `reportDestinations.length` | `changeReportScheduleDay` | Private candidate |
| `reportDestinations.length` | `rescheduleReport` | Private candidate |
| `reportDestinations.length` | `createReportSchedule` | Private candidate |
| `packetReceivers.length` | `updateSensorForwarding` | Private candidate |
| `parserDraftApprovals.length` | `saveParserDraft` | Private candidate |
| `parserDraftApprovals.length` | `finalizeParserDraft` | Private candidate |
