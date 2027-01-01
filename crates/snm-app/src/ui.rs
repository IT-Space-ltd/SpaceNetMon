slint::slint! {
    #[edition = "1.19"]
    import { LineEdit, CheckBox, TabWidget, ListView, Palette, ScrollView, TextEdit } from "std-widgets.slint";
    import { FirewallTab, FirewallBlockedRow, FirewallExternalFirewallRow, FirewallDeviceRuleRow, FirewallForwardedDeviceRow, FirewallForwardingZoneCounterRow, FirewallForwardingZoneRow, FirewallListenRow, FirewallRuleEditorAvailability, FirewallRuleGroupRow, FirewallRuleRow, FirewallServiceRow } from "firewall_tab.slint";
    import { ScorecardTab, ScoreRow, ScoreMarkRow } from "scorecard_tab.slint";
    import { AssistantReviewPanel, AssistantFindingRow, AssistantProtectionChecklistRow } from "assistant_review_panel.slint";
    import { NetworkGraphTab, NetworkGraphNodeRow, NetworkGraphEdgeRow, NetworkGraphListRow } from "network_graph_tab.slint";
    import { AppButton, AppComboBox, ColumnResizer } from "controls.slint";
    import { ItSpaceTheme } from "theme.slint";

    export struct ConnRow {
        key: string,
        label: string,
        proto: string,
        local: string,
        ip: string,
        port: string,
        service: string,
        country: string,
        asn: string,
        state: string,
        depth: int,
        is_group: bool,
        group_kind: int,
        expanded: bool,
        count: int,
        tone: int,
        selected: bool,
        icon: image,
        category_icon: image,
    }

    export struct AppRow {
        app: string,
        conns: string,
        dests: string,
        ports: string,
        volume: string,
        selected: bool,
        icon: image,
        is_child: bool,
        expandable: bool,
        expanded: bool,
    }

    export struct FavoriteRow {
        id: int,
        kind: string,
        value: string,
        note: string,
        icon: image,
        connections: string,
        destinations: string,
        ports: string,
        volume: string,
        selected: bool,
    }

    export struct FavoriteConnRow {
        key: string,
        endpoint: string,
        app: string,
        proto: string,
        ip: string,
        port: string,
        service: string,
        country: string,
        asn: string,
        state: string,
        volume: string,
        icon: image,
    }

    export struct EventRow {
        time: string,
        kind: string,
        text: string,
    }

    export struct SimpleRow {
        key: string,
        name: string,
        count: string,
        detail: string,
        selected: bool,
        ratio: float,
        icon: image,
        flag-x: int,
        flag-y: int,
    }

    export struct ProtectionServiceText {
        action_uninstall: string,
        action_uninstalling: string,
        dialog_title: string,
        dialog_summary: string,
        dialog_effects: string,
        dialog_retention: string,
        cancel: string,
    }

    export struct CountryRow {
        key: string,
        icon: image,
        flag-x: int,
        flag-y: int,
        country: string,
        code: string,
        connections: string,
        asn: string,
        direction: string,
        volume: string,
        first-seen: string,
        last-seen: string,
        threat: bool,
        selected: bool,
    }

    export struct DetailRow {
        is_section: bool,
        label: string,
        value: string,
        lines: int,
        action_url: string,
        action_label: string,
        history_heights: [int],
        history_bands: [int],
    }

    export struct AssistantMutedRow {
        display: string,
        app_key: string,
    }

    export struct FirewallAskOfferRow {
        key: string,
        app: string,
        endpoint: string,
        scope: string,
        detail: string,
        selected: bool,
    }

    export struct BlacklistRow {
        id: int,
        kind: string,
        value: string,
        source: string,
        enabled: bool,
        usage: string,
        last_used: string,
    }

    export struct NetworkRow {
        name: string,
        addresses: string,
        mac: string,
        mtu: string,
        speed: string,
        rate: string,
        selected: bool,
    }

    export struct SecurityMatchRow {
        key: string,
        app: string,
        endpoint: string,
        indicator: string,
        source: string,
        service: string,
    }

    export struct SecurityFeedRow {
        source: string,
        indicators: string,
        enabled: string,
        matches: string,
        last-used: string,
    }

    export struct SecurityHistoryRow {
        time: string,
        text: string,
    }

    export struct AdblockQueryRow {
        time: string,
        name: string,
        query-type: string,
        result: string,
        pattern: string,
        client: string,
        catalog: string,
        icon: image,
    }

    export struct AdblockListRow {
        list-id: int,
        name: string,
        url: string,
        category: string,
        license: string,
        rules: string,
        unsupported: string,
        updated: string,
        enabled: bool,
        assistant_highlighted: bool,
    }

    export struct SuggestedAdblockRow {
        feed-index: int,
        name: string,
        url: string,
        category: string,
        license: string,
        description: string,
        installed: bool,
        pending: bool,
        is-header: bool,
        collapsed: bool,
    }

    component RowText inherits Text {
        font-size: 14px;
        color: ItSpaceTheme.foreground;
        vertical-alignment: center;
        overflow: elide;
    }

    component HeaderText inherits Text {
        font-size: 13px;
        font-weight: 700;
        color: ItSpaceTheme.foreground;
        vertical-alignment: center;
        overflow: elide;
    }

    component SettingsParagraph inherits Text {
        color: ItSpaceTheme.foreground.transparentize(0.24);
        font-size: 14px;
        wrap: word-wrap;
        line-height-factor: 1.15;
        horizontal-stretch: 1;
    }

    component SelectableText inherits TextInput {
        read-only: true;
        color: ItSpaceTheme.foreground;
        font-size: 13px;
        wrap: word-wrap;
    }

    component Panel inherits Rectangle {
        background: ItSpaceTheme.surface;
        border-radius: 10px;
        border-width: 1px;
        border-color: ItSpaceTheme.foreground.transparentize(0.88);
    }

    component LegendDot inherits Rectangle {
        in property <color> dot_color;
        width: 10px;
        background: transparent;
        Rectangle {
            width: 10px;
            height: 10px;
            x: 0px;
            y: (parent.height - self.height) / 2;
            border-radius: 5px;
            background: root.dot_color;
        }
    }

    component DetailBadge inherits Rectangle {
        in property <string> label;
        in property <color> badge_background: ItSpaceTheme.foreground.transparentize(0.92);
        in property <color> badge_color: ItSpaceTheme.foreground.transparentize(0.28);
        width: badge_text.preferred-width + 20px;
        height: 23px;
        border-radius: 11px;
        background: root.badge_background;
        badge_text := Text {
            text: root.label;
            x: 10px;
            height: parent.height;
            vertical-alignment: center;
            color: root.badge_color;
            font-size: 12px;
            font-weight: 700;
        }
    }

    component DetailActionButton inherits Rectangle {
        in property <string> label;
        in property <color> action_background: ItSpaceTheme.accent.transparentize(0.78);
        in property <color> action_color: ItSpaceTheme.foreground;
        in property <bool> enabled: true;
        callback clicked();
        width: max(66px, action_text.preferred-width + 18px);
        height: 27px;
        border-radius: 7px;
        background: !root.enabled ? ItSpaceTheme.control-disabled : (action_touch.has-hover ? ItSpaceTheme.control-hover : ItSpaceTheme.control);
        border-width: 1px;
        border-color: root.enabled ? root.action_color.transparentize(0.72) : ItSpaceTheme.control-border.transparentize(0.45);
        opacity: root.enabled ? 1 : 0.62;
        action_touch := TouchArea {
            mouse-cursor: root.enabled ? pointer : default;
            clicked => {
                if root.enabled {
                    root.clicked();
                }
            }
        }
        action_text := Text {
            text: root.label;
            width: parent.width;
            height: parent.height;
            horizontal-alignment: center;
            vertical-alignment: center;
            color: root.enabled ? root.action_color : ItSpaceTheme.foreground.transparentize(0.52);
            font-size: 12px;
            font-weight: 700;
        }
    }

    component TableActionButton inherits Rectangle {
        in property <string> label;
        in property <color> action_color: ItSpaceTheme.foreground;
        callback clicked();
        width: 68px;
        height: 24px;
        border-radius: 7px;
        background: touch.has-hover ? ItSpaceTheme.control-hover : ItSpaceTheme.control;
        border-width: 1px;
        border-color: root.action_color.transparentize(0.68);
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.clicked(); }
        }
        Text {
            text: root.label;
            width: parent.width;
            height: parent.height;
            horizontal-alignment: center;
            vertical-alignment: center;
            color: root.action_color;
            font-size: 12px;
            font-weight: 700;
        }
    }

    component SecurityCard inherits Panel {
        in property <string> title;
        in property <string> value;
        in property <string> explanation;
        horizontal-stretch: 1;
        clip: true;
        VerticalLayout {
            padding: 11px;
            spacing: 3px;
            Text { text: root.title; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; font-weight: 700; }
            SelectableText { text: root.value; color: ItSpaceTheme.foreground; font-size: 20px; font-weight: 700; height: 25px; single-line: true; wrap: no-wrap; }
            SelectableText { text: root.explanation; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; height: 31px; }
        }
    }

    component SecurityStatusItem inherits VerticalLayout {
        in property <string> label;
        in property <string> value;
        in property <color> value-color: ItSpaceTheme.foreground;
        horizontal-stretch: 1;
        spacing: 2px;
        Rectangle { height: 10px; }
        Text { text: root.label; color: ItSpaceTheme.foreground.transparentize(0.32); font-size: 12px; font-weight: 700; overflow: elide; }
        Text { text: root.value; color: root.value-color; font-size: 15px; font-weight: 700; overflow: elide; }
    }

    component SettingsNavButton inherits Rectangle {
        in property <string> title;
        in property <bool> selected;
        callback clicked();
        height: 38px;
        border-radius: 8px;
        background: root.selected ? ItSpaceTheme.accent.transparentize(0.78) : touch.has-hover ? ItSpaceTheme.foreground.transparentize(0.94) : transparent;
        border-width: root.selected ? 1px : 0px;
        border-color: ItSpaceTheme.accent.transparentize(0.56);
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.clicked(); }
        }
        HorizontalLayout {
            padding-left: 11px;
            padding-right: 9px;
            spacing: 8px;
            Rectangle {
                width: 5px;
                height: 17px;
                y: 9px;
                border-radius: 2.5px;
                background: root.selected ? ItSpaceTheme.accent : transparent;
            }
            Text {
                text: root.title;
                color: root.selected ? ItSpaceTheme.foreground : ItSpaceTheme.foreground.transparentize(0.14);
                font-size: 14px;
                font-weight: root.selected ? 700 : 500;
                vertical-alignment: center;
                overflow: elide;
            }
        }
    }

    component SettingsMetric inherits Panel {
        in property <string> title;
        in property <string> value;
        in property <string> explanation;
        horizontal-stretch: 1;
        clip: true;
        VerticalLayout {
            padding: 10px;
            spacing: 3px;
            Text { text: root.title; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; font-weight: 700; }
            Text { text: root.value; color: ItSpaceTheme.foreground; font-size: 18px; font-weight: 700; overflow: elide; }
            Text { text: root.explanation; color: ItSpaceTheme.foreground.transparentize(0.36); font-size: 12px; wrap: word-wrap; overflow: elide; }
        }
    }


    component DetailsPanel inherits Panel {
        background: ItSpaceTheme.surface-opaque;
        border-color: ItSpaceTheme.control-border;
        in property <string> details_title;
        in property <string> details_subtitle;
        in property <string> stat_left_label;
        in property <string> stat_left_value;
        in property <string> stat_right_label;
        in property <string> stat_right_value;
        in property <image> details_icon;
        in property <[DetailRow]> detail_rows;
        in-out property <string> detail_item_key;
        in-out property <string> detail_kind;
        in-out property <string> detail_platform;
        in-out property <string> detail_identifiers;
        in-out property <string> detail_note;
        in-out property <bool> detail_has_match;
        in-out property <bool> detail_has_overrides;
        in-out property <bool> detail_edit_open;
        in-out property <string> edit_display_name;
        in-out property <string> edit_category;
        in-out property <string> edit_summary;
        in-out property <string> edit_description;
        in-out property <string> custom_display_name;
        in-out property <string> custom_summary;
        in-out property <string> custom_description;
        in property <bool> protection_visible: false;
        in property <string> protection_verdict: "";
        in property <bool> score_visible: false;
        in property <int> score_decision: -1;
        in property <bool> score_assistant_visible: false;
        in property <string> score_assistant_case_id: "";
        in property <string> assistant_open_label: "";
        in-out property <bool> score_mark_choice_open: false;
        in-out property <int> score_mark_scope_index: 0;
        in-out property <int> score_mark_expiry_index: 0;
        in-out property <bool> rule_choice_open: false;
        in-out property <string> rule_choice_action: "Allow";
        in-out property <int> rule_destination_scope_index: 0;
        in-out property <int> rule_port_scope_index: 0;
        in-out property <int> rule_duration_index: 0;
        in property <bool> show_domain_action: false;
        in property <string> context_kind: "";
        in property <bool> network_forwarding_available: false;
        in property <bool> internet_expanded: false;
        in property <[FirewallDeviceRuleRow]> network_device_rule_rows: [];
        in-out property <bool> network_edit_open: false;
        in-out property <string> network_edit_name: "";
        in-out property <int> network_edit_kind_index: 0;
        callback close_details();
        callback detail_allow();
        callback detail_block();
        callback detail_block_domain();
        callback detail_create_rule();
        callback detail_show_rules();
        callback detail_score_fine();
        callback detail_score_suspicious();
        callback detail_score_watch();
        callback detail_score_undo();
        callback assistant_open_case(string);
        callback detail_score_mark_confirm();
        callback detail_score_mark_cancel();
        callback detail_rule_choice_confirm();
        callback detail_rule_choice_cancel();
        callback copy_detail_row(string);
        callback open_detail_link(string);
        callback save_detail_note();
        callback copy_detail_identifiers();
        callback save_detail_overrides();
        callback reset_detail_overrides();
        callback add_detail_description();
        callback toggle_detail_edit();
        callback network_graph_internet_expansion_toggled();
        callback network_device_save();
        callback network_device_copy_ip();
        callback network_device_copy_mac();
        callback network_device_show_connections();
        callback network_device_forwarding_rule();
        callback network_device_quarantine();
        callback network_device_rule_toggled(string, bool);
        callback network_device_rule_edit(string);
        callback network_device_rule_remove(string);
        callback network_device_forget();
        clip: true;

        VerticalLayout {
            padding: 12px;
            spacing: 9px;

            HorizontalLayout {
                height: 76px;
                spacing: 10px;
                Rectangle {
                    width: 44px;
                    background: transparent;
                    Image {
                        source: root.details_icon;
                        width: 32px;
                        height: 32px;
                        x: (parent.width - self.width) / 2;
                        y: (parent.height - self.height) / 2;
                    }
                }
                VerticalLayout {
                    horizontal-stretch: 1;
                    spacing: 3px;
                    Rectangle { height: 2px; }
                    SelectableText {
                        text: root.details_title;
                        color: ItSpaceTheme.foreground;
                        font-size: 19px;
                        font-weight: 700;
                        horizontal-stretch: 1;
                        height: 23px;
                        single-line: true; wrap: no-wrap;
                    }
                    SelectableText {
                        text: root.details_subtitle;
                        color: ItSpaceTheme.foreground.transparentize(0.28);
                        font-size: 13.5px;
                        horizontal-stretch: 1;
                        height: 19px;
                        single-line: true; wrap: no-wrap;
                    }
                    HorizontalLayout {
                        height: 24px;
                        spacing: 7px;
                        if root.detail_kind != "": DetailBadge {
                            label: root.detail_kind;
                            badge_background: ItSpaceTheme.download.transparentize(0.84);
                            badge_color: ItSpaceTheme.info;
                        }
                        if root.detail_platform != "": DetailBadge {
                            label: root.detail_platform;
                            badge_background: ItSpaceTheme.foreground.transparentize(0.9);
                            badge_color: ItSpaceTheme.foreground.transparentize(0.26);
                        }
                        if root.protection_verdict != "": DetailBadge {
                            label: root.protection_verdict;
                            badge_background: root.protection_verdict == "Blocked" ? #d94d5a.transparentize(0.78) : (root.protection_verdict == "Allowed" ? ItSpaceTheme.download.transparentize(0.8) : (root.protection_verdict == "Ask" ? ItSpaceTheme.accent.transparentize(0.78) : (root.protection_verdict == "Listed" ? ItSpaceTheme.warning.transparentize(0.78) : ItSpaceTheme.foreground.transparentize(0.9))));
                            badge_color: root.protection_verdict == "Blocked" ? (Palette.color-scheme == ColorScheme.dark ? #f3aab1 : #9f2635) : (root.protection_verdict == "Allowed" ? ItSpaceTheme.download : (root.protection_verdict == "Ask" ? ItSpaceTheme.info : (root.protection_verdict == "Listed" ? ItSpaceTheme.warning-text : ItSpaceTheme.foreground.transparentize(0.26))));
                        }
                        Rectangle { horizontal-stretch: 1; }
                    }
                }
            }

            HorizontalLayout {
                height: 56px;
                spacing: 9px;
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 10px;
                    background: ItSpaceTheme.accent.transparentize(0.84);
                    VerticalLayout {
                        padding: 7px;
                        spacing: 1px;
                        Text {
                            text: root.stat_left_label;
                            color: ItSpaceTheme.foreground.transparentize(0.32);
                            font-size: 12px;
                            horizontal-alignment: center;
                        }
                        Text {
                            text: root.stat_left_value;
                            color: ItSpaceTheme.foreground;
                            font-size: 17px;
                            font-weight: 700;
                            horizontal-alignment: center;
                            overflow: elide;
                        }
                    }
                }
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 10px;
                    background: ItSpaceTheme.accent.transparentize(0.72);
                    VerticalLayout {
                        padding: 7px;
                        spacing: 1px;
                        Text {
                            text: root.stat_right_label;
                            color: ItSpaceTheme.foreground.transparentize(0.32);
                            font-size: 12px;
                            horizontal-alignment: center;
                        }
                        Text {
                            text: root.stat_right_value;
                            color: ItSpaceTheme.foreground;
                            font-size: 16px;
                            font-weight: 700;
                            horizontal-alignment: center;
                            overflow: elide;
                        }
                    }
                }
            }

            if root.protection_visible: HorizontalLayout {
                height: 29px;
                spacing: 6px;
                DetailActionButton {
                    label: "Allow";
                    action_background: ItSpaceTheme.download.transparentize(0.78);
                    action_color: ItSpaceTheme.download;
                    clicked => { root.detail_allow(); }
                }
                DetailActionButton {
                    label: "Block";
                    action_background: #d94d5a.transparentize(0.78);
                    action_color: Palette.color-scheme == ColorScheme.dark ? #f3aab1 : #9f2635;
                    clicked => { root.detail_block(); }
                }
                if root.show_domain_action: DetailActionButton {
                    label: "Block domain";
                    action_background: #d94d5a.transparentize(0.86);
                    action_color: Palette.color-scheme == ColorScheme.dark ? #f3aab1 : #9f2635;
                    clicked => { root.detail_block_domain(); }
                }
                DetailActionButton {
                    label: "Create rule";
                    clicked => { root.detail_create_rule(); }
                }
                DetailActionButton {
                    label: "Show rules";
                    clicked => { root.detail_show_rules(); }
                }
                Rectangle { horizontal-stretch: 1; }
            }

            if root.score_visible: HorizontalLayout {
                height: 29px;
                spacing: 6px;
                DetailActionButton {
                    label: "Looks fine";
                    action_background: ItSpaceTheme.success.transparentize(0.78);
                    action_color: ItSpaceTheme.success;
                    clicked => { root.detail_score_fine(); }
                }
                DetailActionButton {
                    label: "Suspicious";
                    action_background: ItSpaceTheme.warning.transparentize(0.76);
                    action_color: ItSpaceTheme.warning-text;
                    clicked => { root.detail_score_suspicious(); }
                }
                DetailActionButton {
                    label: "Watch";
                    clicked => { root.detail_score_watch(); }
                }
                if root.score_decision != -1 && root.width >= 470px: Text {
                    text: root.score_decision == 0 ? "Marked: looks fine" : "Marked: suspicious";
                    color: ItSpaceTheme.foreground.transparentize(0.28);
                    font-size: 12px;
                    vertical-alignment: center;
                    overflow: elide;
                }
                if root.score_decision != -1: DetailActionButton {
                    label: "Undo";
                    clicked => { root.detail_score_undo(); }
                }
                Rectangle { horizontal-stretch: 1; }
            }

            if root.score_visible && root.score_assistant_visible: HorizontalLayout {
                height: 29px;
                spacing: 6px;
                DetailActionButton {
                    label: root.assistant_open_label;
                    clicked => { root.assistant_open_case(root.score_assistant_case_id); }
                }
                Rectangle { horizontal-stretch: 1; }
            }

            Rectangle {
                height: 1px;
                background: ItSpaceTheme.foreground.transparentize(0.88);
            }

            ScrollView {
                vertical-stretch: 1;
                VerticalLayout {
                    spacing: 0px;
                    for row in root.detail_rows: Rectangle {
                        property <bool> expanded: false;
                        height: row.is_section ? 39px : (row.lines > 8 && !expanded ? 150px : (30px + row.lines * 22px + (row.history_heights.length > 0 ? 42px : 0px)));
                        background: transparent;
                        clip: true;
                        if row.is_section: HorizontalLayout {
                            padding-top: 9px;
                            spacing: 7px;
                            Text {
                                text: row.label;
                                color: ItSpaceTheme.foreground.transparentize(0.3);
                                font-size: 12.5px;
                                font-weight: 700;
                                vertical-alignment: center;
                            }
                            Rectangle {
                                horizontal-stretch: 1;
                                height: 1px;
                                y: 15px;
                                background: ItSpaceTheme.foreground.transparentize(0.9);
                            }
                        }
                        if !row.is_section: HorizontalLayout {
                            padding-left: 3px;
                            padding-right: 2px;
                            spacing: 8px;
                            Text {
                                text: row.label;
                                width: 130px;
                                color: ItSpaceTheme.foreground.transparentize(0.36);
                                font-size: 14px;
                                vertical-alignment: top;
                            }
                            VerticalLayout {
                                horizontal-stretch: 1;
                                spacing: 4px;
                                SelectableText {
                                    text: row.value;
                                    horizontal-stretch: 1;
                                    vertical-stretch: 1;
                                    enabled: true;
                                    font-size: 15.5px;
                                }
                                if row.history_heights.length > 0: Rectangle {
                                    height: 38px;
                                    HorizontalLayout {
                                        spacing: 2px;
                                        alignment: start;
                                        for bar_height[index] in row.history_heights: Rectangle {
                                            width: 5px;
                                            height: 34px;
                                            background: transparent;
                                            Rectangle {
                                                width: parent.width;
                                                height: bar_height * 1px;
                                                y: parent.height - self.height;
                                                border-radius: 1.5px;
                                                background: row.history_bands[index] == 2 ? ItSpaceTheme.danger : row.history_bands[index] == 1 ? ItSpaceTheme.warning : ItSpaceTheme.success;
                                            }
                                        }
                                    }
                                }
                            }
                            if row.lines > 8: Rectangle {
                                width: 58px;
                                height: 20px;
                                border-radius: 8px;
                                background: expand_touch.has-hover ? ItSpaceTheme.foreground.transparentize(0.86) : ItSpaceTheme.foreground.transparentize(0.93);
                                expand_touch := TouchArea {
                                    mouse-cursor: pointer;
                                    clicked => { expanded = !expanded; }
                                }
                                Text {
                                    text: expanded ? "collapse" : "expand";
                                    width: parent.width;
                                    height: parent.height;
                                    horizontal-alignment: center;
                                    vertical-alignment: center;
                                    color: ItSpaceTheme.foreground.transparentize(0.34);
                                    font-size: 12px;
                                }
                            }
                            if row.action_url != "": Rectangle {
                                width: max(44px, open_text.preferred-width + 8px);
                                height: 20px;
                                border-radius: 8px;
                                background: open_touch.has-hover ? ItSpaceTheme.download.transparentize(0.72) : ItSpaceTheme.accent.transparentize(0.78);
                                open_touch := TouchArea {
                                    mouse-cursor: pointer;
                                    clicked => { root.open_detail_link(row.action_url); }
                                }
                                open_text := Text {
                                    text: row.action_label;
                                    width: parent.width;
                                    height: parent.height;
                                    horizontal-alignment: center;
                                    vertical-alignment: center;
                                    color: open_touch.has-hover ? ItSpaceTheme.info : ItSpaceTheme.foreground.transparentize(0.4);
                                    font-size: 11.5px;
                                }
                            }
                        }
                    }
                }
            }

            if root.context_kind == "internet-node": VerticalLayout {
                spacing: 6px;
                HorizontalLayout {
                    height: 29px;
                    spacing: 6px;
                    DetailActionButton {
                        label: root.internet_expanded ? "Hide applications" : "Show applications";
                        clicked => { root.network_graph_internet_expansion_toggled(); }
                    }
                    Rectangle { horizontal-stretch: 1; }
                }
                Text {
                    text: "Shows connections this computer made. It does not show other devices' traffic unless forwarding is on.";
                    color: ItSpaceTheme.foreground.transparentize(0.42);
                    font-size: 11.5px;
                    wrap: word-wrap;
                }
            }

            if root.context_kind == "network-device": Rectangle {
                height: 1px;
                background: ItSpaceTheme.foreground.transparentize(0.88);
            }

            if root.context_kind == "network-device": VerticalLayout {
                spacing: 6px;
                HorizontalLayout {
                    height: 29px;
                    spacing: 6px;
                    DetailActionButton {
                        label: "Rename / type";
                        clicked => { root.network_edit_open = !root.network_edit_open; }
                    }
                    DetailActionButton {
                        label: "Copy IP";
                        clicked => { root.network_device_copy_ip(); }
                    }
                    DetailActionButton {
                        label: "Copy MAC";
                        clicked => { root.network_device_copy_mac(); }
                    }
                    DetailActionButton {
                        label: "Connections";
                        clicked => { root.network_device_show_connections(); }
                    }
                    Rectangle { horizontal-stretch: 1; }
                }
                HorizontalLayout {
                    height: 29px;
                    spacing: 6px;
                    if root.detail_item_key != "this-computer": DetailActionButton {
                        label: "Create device rule";
                        enabled: root.network_forwarding_available;
                        clicked => { root.network_device_forwarding_rule(); }
                    }
                    if root.detail_item_key != "this-computer": DetailActionButton {
                        label: "Quarantine";
                        enabled: root.network_forwarding_available;
                        action_background: #d94d5a.transparentize(0.82);
                        action_color: Palette.color-scheme == ColorScheme.dark ? #f3aab1 : #9f2635;
                        clicked => { root.network_device_quarantine(); }
                    }
                    if root.detail_item_key != "this-computer": DetailActionButton {
                        label: "Forget device";
                        action_background: #d94d5a.transparentize(0.82);
                        action_color: Palette.color-scheme == ColorScheme.dark ? #f3aab1 : #9f2635;
                        clicked => { root.network_device_forget(); }
                    }
                    Rectangle { horizontal-stretch: 1; }
                }
                Text {
                    text: root.detail_item_key == "this-computer" ? "This computer is governed by normal host rules, not forwarded-device rules" : (root.network_forwarding_available ? "Forwarding device rules use the addresses observed for this device; identities are not spoof-proof" : "Forwarding is off or unavailable; enable Firewall → Forwarding to create device rules");
                    color: ItSpaceTheme.foreground.transparentize(0.42);
                    font-size: 11.5px;
                    wrap: word-wrap;
                }
                if root.network_forwarding_available: VerticalLayout {
                    spacing: 4px;
                    Text {
                        text: root.network_device_rule_rows.length == 0 ? "Rules for this device: none configured" : "Rules for this device";
                        color: ItSpaceTheme.foreground.transparentize(0.18);
                        font-size: 12px;
                        font-weight: 700;
                    }
                    for rule in root.network_device_rule_rows: Rectangle {
                        height: 50px;
                        border-radius: 7px;
                        border-width: 1px;
                        border-color: ItSpaceTheme.control-border;
                        background: ItSpaceTheme.foreground.transparentize(0.965);
                        VerticalLayout {
                            padding-left: 7px;
                            padding-right: 7px;
                            padding-top: 4px;
                            spacing: 2px;
                            HorizontalLayout {
                                height: 24px;
                                spacing: 6px;
                                CheckBox {
                                    horizontal-stretch: 1;
                                    text: rule.label + " · " + rule.direction + " · " + rule.action;
                                    checked: rule.enabled;
                                    toggled => { root.network_device_rule_toggled(rule.id, self.checked); }
                                }
                                DetailActionButton { label: "Edit"; clicked => { root.network_device_rule_edit(rule.id); } }
                                DetailActionButton {
                                    label: "Delete";
                                    action_background: #d94d5a.transparentize(0.82);
                                    action_color: Palette.color-scheme == ColorScheme.dark ? #f3aab1 : #9f2635;
                                    clicked => { root.network_device_rule_remove(rule.id); }
                                }
                            }
                            Text {
                                text: rule.scope + " · " + rule.interface_zone + " · " + rule.expiry + (rule.warning.is-empty ? "" : " · " + rule.warning);
                                color: rule.warning.is-empty ? ItSpaceTheme.foreground.transparentize(0.42) : ItSpaceTheme.warning-text;
                                font-size: 11px;
                                overflow: elide;
                            }
                        }
                    }
                }
                if root.network_edit_open: Rectangle {
                    height: 92px;
                    border-radius: 8px;
                    border-width: 1px;
                    border-color: ItSpaceTheme.control-border;
                    background: ItSpaceTheme.foreground.transparentize(0.965);
                    VerticalLayout {
                        padding: 8px;
                        spacing: 6px;
                        HorizontalLayout {
                            height: 30px;
                            spacing: 7px;
                            Text { text: "Name"; width: 42px; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; vertical-alignment: center; }
                            LineEdit {
                                horizontal-stretch: 1;
                                height: 30px;
                                placeholder-text: "Device label stored locally";
                                text <=> root.network_edit_name;
                            }
                        }
                        HorizontalLayout {
                            height: 30px;
                            spacing: 7px;
                            Text { text: "Type"; width: 42px; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; vertical-alignment: center; }
                            AppComboBox {
                                horizontal-stretch: 1;
                                model: ["Automatic guess", "Unknown", "Laptop", "Desktop", "Phone", "Tablet", "TV", "Speaker", "Printer", "Router", "Switch / access point", "NAS", "Camera", "Game console", "Smart-home / IoT", "This computer"];
                                current-index <=> root.network_edit_kind_index;
                            }
                            DetailActionButton {
                                label: "Save";
                                clicked => { root.network_device_save(); }
                            }
                            DetailActionButton {
                                label: "Cancel";
                                clicked => { root.network_edit_open = false; }
                            }
                        }
                    }
                }
            }

        }

        if root.score_mark_choice_open: Rectangle {
            x: 12px;
            y: 142px;
            width: parent.width - 24px;
            height: 262px;
            border-radius: 10px;
            background: ItSpaceTheme.surface-opaque;
            border-width: 1px;
            border-color: ItSpaceTheme.success.transparentize(0.35);
            VerticalLayout {
                padding: 12px;
                spacing: 6px;
                Text {
                    text: "Looks fine";
                    color: ItSpaceTheme.foreground;
                    font-size: 15px;
                    font-weight: 800;
                    height: 21px;
                }
                Text {
                    text: "Choose what this decision applies to.";
                    color: ItSpaceTheme.foreground.transparentize(0.18);
                    font-size: 12px;
                    height: 15px;
                }
                Text {
                    text: "Apply to";
                    color: ItSpaceTheme.foreground.transparentize(0.3);
                    font-size: 12px;
                    height: 14px;
                }
                AppComboBox {
                    height: 29px;
                    model: ["This item", "This app", "This destination"];
                    current-index <=> root.score_mark_scope_index;
                }
                Text {
                    text: "Expiry";
                    color: ItSpaceTheme.foreground.transparentize(0.3);
                    font-size: 12px;
                    height: 14px;
                }
                AppComboBox {
                    height: 29px;
                    model: ["30 days", "1 year", "never"];
                    current-index <=> root.score_mark_expiry_index;
                    enabled: root.score_mark_scope_index != 0;
                }
                Text {
                    text: "Expiry applies to app and destination marks. Item decisions stay in the existing item feedback record.";
                    color: ItSpaceTheme.foreground.transparentize(0.34);
                    font-size: 12px;
                    height: 28px;
                    wrap: word-wrap;
                }
                HorizontalLayout {
                    height: 30px;
                    spacing: 8px;
                    Rectangle { horizontal-stretch: 1; }
                    DetailActionButton {
                        label: "Cancel";
                        clicked => { root.detail_score_mark_cancel(); }
                    }
                    DetailActionButton {
                        label: "Looks fine";
                        action_background: ItSpaceTheme.success.transparentize(0.76);
                        action_color: ItSpaceTheme.success;
                        clicked => { root.detail_score_mark_confirm(); }
                    }
                }
            }
        }

        if root.rule_choice_open: Rectangle {
            x: 12px;
            y: 142px;
            width: parent.width - 24px;
            height: 272px;
            border-radius: 10px;
            background: ItSpaceTheme.surface-opaque;
            border-width: 1px;
            border-color: ItSpaceTheme.accent.transparentize(0.35);
            VerticalLayout {
                padding: 12px;
                spacing: 7px;
                Text {
                    text: root.rule_choice_action + " connection";
                    color: ItSpaceTheme.foreground;
                    font-size: 15px;
                    font-weight: 800;
                    height: 21px;
                }
                Text {
                    text: "Destination scope";
                    color: ItSpaceTheme.foreground.transparentize(0.3);
                    font-size: 12px;
                    height: 15px;
                }
                AppComboBox {
                    height: 30px;
                    model: ["This host", "Whole domain", "This IP", "Any destination"];
                    current-index <=> root.rule_destination_scope_index;
                }
                HorizontalLayout {
                    height: 30px;
                    spacing: 8px;
                    VerticalLayout {
                        horizontal-stretch: 1;
                        spacing: 3px;
                        Text { text: "Port"; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; height: 14px; }
                        AppComboBox {
                            height: 28px;
                            model: ["This port", "Any port"];
                            current-index <=> root.rule_port_scope_index;
                        }
                    }
                    VerticalLayout {
                        horizontal-stretch: 1;
                        spacing: 3px;
                        Text { text: "Duration"; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; height: 14px; }
                        AppComboBox {
                            height: 28px;
                            model: ["Permanent", "5 minutes", "1 hour", "Until reboot", "Once", "Until app exits"];
                            current-index <=> root.rule_duration_index;
                        }
                    }
                }
                Text {
                    text: "Host and domain scopes are enforced through DNS answers observed by the local SpaceNetMon resolver plus short-lived certificate-validated TLS-inspection observations; direct/bypassed DNS and unauthenticated SNI are not correlated. Rules are pinned to the observed executable when available. Until app exits requires that pin on Linux. Per-application enforcement depends on the platform; macOS cannot enforce application scope.";
                    color: ItSpaceTheme.warning-text;
                    font-size: 12px;
                    wrap: word-wrap;
                    height: 44px;
                }
                HorizontalLayout {
                    height: 30px;
                    spacing: 8px;
                    Rectangle { horizontal-stretch: 1; }
                    DetailActionButton {
                        label: "Cancel";
                        clicked => { root.detail_rule_choice_cancel(); }
                    }
                    DetailActionButton {
                        label: root.rule_choice_action;
                        action_background: root.rule_choice_action == "Allow" ? ItSpaceTheme.download.transparentize(0.76) : #d94d5a.transparentize(0.76);
                        action_color: root.rule_choice_action == "Allow" ? ItSpaceTheme.download : (Palette.color-scheme == ColorScheme.dark ? #f3aab1 : #9f2635);
                        clicked => { root.detail_rule_choice_confirm(); }
                    }
                }
            }
        }

        // Keep the close control outside the flowing header layout. Very long
        // firewall/help text must never be able to push it outside the clipped
        // panel width.
        Rectangle {
            x: parent.width - 68px;
            y: 12px;
            width: 58px;
            height: 30px;
            border-radius: 7px;
            background: close_touch.has-hover ? #c84d5a : #9f3d4c;
            border-width: 1px;
            border-color: #e0838d;
            close_touch := TouchArea {
                mouse-cursor: pointer;
                clicked => { root.close_details(); }
            }
            Text {
                text: "Close";
                width: parent.width;
                height: parent.height;
                horizontal-alignment: center;
                vertical-alignment: center;
                color: white;
                font-size: 12px;
                font-weight: 700;
            }
        }
    }

    component SimpleList inherits Panel {
        in property <string> title;
        in property <string> kind;
        in property <[SimpleRow]> rows;
        callback row_clicked(int, string);
        callback row_action(int, string, string);
        VerticalLayout {
            padding: 10px;
            spacing: 4px;
            Text { text: root.title; font-size: 14px; font-weight: 700; color: ItSpaceTheme.foreground; }
            Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.86); }
            ListView {
                vertical-stretch: 1;
                for row[i] in root.rows: Rectangle {
                    height: 30px;
                    border-radius: 5px;
                    background: row.selected ? ItSpaceTheme.accent.transparentize(0.74) : transparent;
                    overview_context_menu := ContextMenuArea {
                        Menu {
                            MenuItem { title: "Open in Connections"; activated => { overview_context_menu.close(); root.row_action(i, root.kind, "connections"); } }
                            MenuItem { title: "Open in Apps"; activated => { overview_context_menu.close(); root.row_action(i, root.kind, "apps"); } }
                        }
                        Rectangle {
                            background: transparent;
                            TouchArea {
                                clicked => { root.row_clicked(i, root.kind); }
                            }
                            HorizontalLayout {
                                padding-left: 5px;
                                padding-right: 5px;
                                spacing: 7px;
                                Rectangle {
                                    width: 26px;
                                    background: transparent;
                                    if row.flag-x >= 0: Rectangle {
                                        x: 1px;
                                        y: 6px;
                                        width: 24px;
                                        height: 18px;
                                        border-radius: 2px;
                                        clip: true;
                                        background: ItSpaceTheme.foreground.transparentize(0.9);
                                        Image {
                                            x: -row.flag-x * 1px;
                                            y: -row.flag-y * 1px;
                                            width: 384px;
                                            height: 288px;
                                            source: @image-url("../assets/flags_sprite.png");
                                            image-fit: fill;
                                        }
                                    }
                                    if row.flag-x < 0: Image {
                                        x: 4px;
                                        y: 6px;
                                        width: 18px;
                                        height: 18px;
                                        source: row.icon;
                                        image-fit: contain;
                                    }
                                }
                                RowText { text: row.name; horizontal-stretch: 1; }
                                RowText { text: row.count; width: 58px; horizontal-alignment: right; }
                            }
                        }
                    }
                }
            }
        }
    }

    component ToolbarButton inherits AppButton {
    }

    component ToolbarPill inherits Rectangle {
        in property <string> label;
        in property <string> value;
        callback clicked();
        width: pill_label.preferred-width + pill_value.preferred-width + pill_arrow.preferred-width + 32px;
        height: 32px;
        horizontal-stretch: 0;
        border-radius: 8px;
        background: touch.has-hover ? ItSpaceTheme.control-hover : ItSpaceTheme.control;
        border-width: 1px;
        border-color: ItSpaceTheme.control-border;
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.clicked(); }
        }
        HorizontalLayout {
            padding-left: 10px;
            padding-right: 10px;
            spacing: 6px;
            pill_label := Text {
                text: root.label;
                color: ItSpaceTheme.foreground.transparentize(0.42);
                font-size: 11.5px;
                vertical-alignment: center;
            }
            pill_value := Text {
                text: root.value;
                color: ItSpaceTheme.foreground;
                font-size: 12px;
                font-weight: 650;
                vertical-alignment: center;
            }
            pill_arrow := Text {
                text: "▾";
                color: ItSpaceTheme.foreground.transparentize(0.42);
                font-size: 11px;
                vertical-alignment: center;
            }
        }
    }

    component ToolbarSwitch inherits Rectangle {
        in property <string> text;
        in property <bool> checked;
        callback toggled(bool);
        width: switch_text.preferred-width + 41px;
        height: 32px;
        horizontal-stretch: 0;
        border-radius: 8px;
        background: touch.has-hover ? ItSpaceTheme.control-hover : ItSpaceTheme.control;
        border-width: 1px;
        border-color: ItSpaceTheme.control-border;
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.toggled(!root.checked); }
        }
        content := HorizontalLayout {
            padding-left: 4px;
            padding-right: 5px;
            spacing: 4px;
            Rectangle {
                width: 28px;
                background: transparent;
                Rectangle {
                    width: 27px;
                    height: 16px;
                    y: (parent.height - self.height) / 2;
                    border-radius: 8px;
                    background: root.checked ? ItSpaceTheme.accent.transparentize(0.18) : ItSpaceTheme.foreground.transparentize(0.82);
                    Rectangle {
                        width: 12px;
                        height: 12px;
                        y: 2px;
                        x: root.checked ? 13px : 2px;
                        border-radius: 6px;
                        background: root.checked ? #ffffff : ItSpaceTheme.foreground.transparentize(0.18);
                        animate x { duration: 110ms; easing: ease-out; }
                    }
                }
            }
            switch_text := Text {
                text: root.text;
                color: ItSpaceTheme.foreground;
                font-size: 12px;
                vertical-alignment: center;
            }
        }
    }


    component NotificationSwitch inherits Rectangle {
        in property <string> text;
        in property <bool> checked;
        callback toggled(bool);
        width: max(320px, switch_text.preferred-width + 58px);
        height: 38px;
        horizontal-stretch: 1;
        border-radius: 8px;
        background: touch.has-hover ? ItSpaceTheme.foreground.transparentize(0.93) : ItSpaceTheme.foreground.transparentize(0.965);
        border-width: 1px;
        border-color: root.checked ? ItSpaceTheme.accent.transparentize(0.62) : ItSpaceTheme.foreground.transparentize(0.9);
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.toggled(!root.checked); }
        }
        HorizontalLayout {
            padding-left: 8px;
            padding-right: 8px;
            spacing: 8px;
            Rectangle {
                width: 34px;
                background: transparent;
                Rectangle {
                    width: 32px;
                    height: 18px;
                    y: (parent.height - self.height) / 2;
                    border-radius: 9px;
                    background: root.checked ? ItSpaceTheme.accent.transparentize(0.12) : ItSpaceTheme.foreground.transparentize(0.68);
                    Rectangle {
                        width: 14px;
                        height: 14px;
                        y: 2px;
                        x: root.checked ? 16px : 2px;
                        border-radius: 7px;
                        background: root.checked ? #ffffff : ItSpaceTheme.foreground.transparentize(0.12);
                        animate x { duration: 110ms; easing: ease-out; }
                    }
                }
            }
            switch_text := Text {
                text: root.text;
                color: ItSpaceTheme.foreground;
                font-size: 14px;
                vertical-alignment: center;
                horizontal-stretch: 1;
            }
        }
    }

    component IconTabButton inherits Rectangle {
        in property <string> title;
        in property <image> icon;
        in property <bool> selected;
        callback clicked();
        width: max(76px, content.preferred-width);
        border-radius: 8px;
        background: root.selected ? ItSpaceTheme.accent.transparentize(0.78) : touch.has-hover ? ItSpaceTheme.foreground.transparentize(0.94) : transparent;
        border-width: root.selected ? 1px : 0px;
        border-color: ItSpaceTheme.accent.transparentize(0.58);

        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.clicked(); }
        }
        content := HorizontalLayout {
            padding-left: 8px;
            padding-right: 8px;
            spacing: 6px;
            Rectangle {
                width: 20px;
                background: transparent;
                Image {
                    source: root.icon;
                    width: 16px;
                    height: 16px;
                    x: (parent.width - self.width) / 2;
                    y: (parent.height - self.height) / 2;
                }
            }
            Text {
                text: root.title;
                color: root.selected ? ItSpaceTheme.foreground : ItSpaceTheme.foreground.transparentize(0.18);
                font-size: 12px;
                font-weight: root.selected ? 700 : 500;
                vertical-alignment: center;
            }
        }
    }

    component SettingsTab inherits HorizontalLayout {
        in-out property <int> settings_category: 0;
        private property <int> settings_category_safe: settings_category >= 0 && settings_category < settings_titles.length ? settings_category : 0;
        private property <[string]> settings_titles: ["General", "Network", "Threat intelligence", "Adblock lists", "Data & storage", "Scorecard", "Network graph", "Assistant", "About"];
        private property <[string]> settings_subtitles: ["Alerts and application attribution", "Interfaces, capture, and router flow input", "Offline GeoIP, ASN, and local indicator feeds", "Daemon-enforced DNS blocking lists and personal rules", "Retention, backup, and local database cleanup", "Local learning, retention, and advisory scorecard behavior", "Local network graph discovery, retention, and notifications", "Deterministic local review", "Features, version, and changelog"];
        in-out property <string> about_version: "";
        in-out property <string> about_changelog: "";
        in-out property <int> tray_backend_index: 0;
        in-out property <bool> tray_backend_visible: false;
        in-out property <bool> assistant_review_enabled: true;
        in-out property <bool> assistant_learn_enabled: true;
        in-out property <int> assistant_sensitivity_index: 1;
        in-out property <[bool]> assistant_group_enabled: [];
        in-out property <[AssistantMutedRow]> assistant_muted_rows: [];
        in-out property <bool> assistant_pending_mute_visible: false;
        in-out property <string> assistant_pending_mute_display: "";
        in-out property <string> assistant_pending_mute_detail: "";
        in-out property <int> assistant_settings_focus: 0;
        in-out property <string> assistant_settings_status_text: "";
        in-out property <string> assistant_data_status_text: "Assistant local data has not been measured yet";
        in-out property <bool> assistant_restore_dismissed_enabled: false;
        in-out property <bool> assistant_reset_confirm: false;
        in-out property <bool> assistant_clear_learned_confirm: false;
        in-out property <[BlacklistRow]> blacklist_rows: [];
        in-out property <[AdblockListRow]> adblock_list_rows: [];
        in-out property <[SuggestedAdblockRow]> suggested_adblock_rows: [];
        in-out property <bool> adblock_daemon_available: false;
        in-out property <bool> daemon_service_install_state_known: false;
        in-out property <bool> daemon_service_installed: false;
        in-out property <bool> adblock_install_open: false;
        in-out property <bool> adblock_installing: false;
        in-out property <bool> adblock_uninstall_open: false;
        in-out property <bool> adblock_uninstalling: false;
        in-out property <ProtectionServiceText> protection_service_text;
        in-out property <string> protection_service_state_hint_text: "";
        in-out property <string> adblock_error_text: "";
        in-out property <string> adblock_notice_text: "";
        in-out property <string> adblock_allow_text: "";
        in-out property <string> adblock_block_text: "";
        in-out property <string> adblock_url_text: "";
        in-out property <int> adblock_update_index: 1;
        in-out property <int> adblock_block_answer_index: 0;
        in-out property <int> adblock_query_log_index: 1;
        in-out property <int> adblock_encrypted_dns_index: 0;
        in-out property <string> adblock_encrypted_custom_text: "";
        in-out property <string> adblock_encrypted_exceptions_text: "";
        in-out property <string> adblock_encrypted_timeout_text: "1800";
        in-out property <bool> adblock_encrypted_fallback: false;
        in-out property <string> adblock_encrypted_status_text: "Encrypted DNS off";
        in-out property <string> adblock_encrypted_test_result_text: "Manual encrypted-DNS test not run yet.";
        in-out property <bool> lan_discovery_active: false;
        in-out property <string> lan_discovery_status_text: "Active LAN discovery off";
        in-out property <string> lan_discovery_progress_text: "No active scan running";
        in-out property <[NetworkRow]> lan_discovery_interface_rows: [];
        in-out property <int> lan_discovery_interval_index: 0;
        in-out property <int> lan_discovery_retention_index: 1;
        in-out property <string> blacklist_url_text: "";
        in-out property <bool> threat_firewall_enabled: false;
        in-out property <string> threat_firewall_status: "Threat enforcement: off";
        in-out property <string> threat_forward_exceptions_text: "";
        in-out property <bool> dns_bypass_enabled: false;
        in-out property <bool> dns_bypass_block_doh: true;
        in-out property <string> dns_bypass_status: "DNS-bypass protection: off";
        in-out property <string> dns_bypass_exceptions_text: "";
        in-out property <int> security_update_index: 2;
        in-out property <string> geo_country_status: "Not installed";
        in-out property <string> geo_asn_status: "Not installed";
        in-out property <int> history_index: 0;
        in-out property <string> history_sample_count: "0";
        in-out property <string> history_connection_count: "0";
        in-out property <string> history_size_text: "0 B";
        in-out property <string> icon_coverage_value: "0 platform · 0 bundled";
        in-out property <string> icon_coverage_text: "Icon coverage has not run yet";
        in-out property <bool> prefer_builtin_icons: false;
        in-out property <bool> show_brand_logos: true;
        in-out property <string> history_hourly_count: "0";
        in-out property <string> catalog_coverage_text: "0 of 0 apps seen have no catalog information";
        in-out property <string> longterm_stats_text: "";
        in-out property <string> home_location_text: "";
        in-out property <bool> notify_favorites: true;
        in-out property <bool> notify_malware: true;
        in-out property <bool> notify_blacklist: true;
        in-out property <bool> notify_adblock: true;
        in-out property <bool> notify_firewall: true;
        in-out property <bool> notify_dns: true;
        in-out property <bool> notify_protection: true;
        in-out property <bool> notify_ads_summary: false;
        in-out property <bool> notify_connection_timeouts: true;
        in-out property <bool> notify_program_changed: true;
        in-out property <bool> notify_firewall_rollback: true;
        in-out property <bool> notify_forwarded_device: false;
        in-out property <bool> notify_connection_waiting: true;
        in-out property <bool> notify_inbound_blocked: false;
        in-out property <bool> notify_list_update_failed: true;
        in-out property <bool> notify_adblock_pause: true;
        in-out property <bool> notify_hide_names: false;
        in-out property <bool> sound_alerts: false;
        in-out property <bool> capture_enabled: false;
        in-out property <string> selected_interface_text: "All interfaces";
        in-out property <string> capture_status_text: "Capture is starting…";
        in-out property <string> capture_stats_text: "";
        in-out property <string> process_aliases_text: "";
        in-out property <string> runtime_processes_text: "";
        in-out property <string> helper_processes_text: "";
        in-out property <bool> flow_collector_enabled: false;
        in-out property <string> flow_collector_port: "2055";
        in-out property <string> flow_status_text: "Flow collector disabled";
        in-out property <string> flow_stats_text: "";
        in-out property <string> flow_recent_text: "";
        in-out property <bool> scorecard_learn: false;
        in-out property <int> scorecard_days_index: 1;
        in-out property <string> scorecard_learning_disclosure: "";
        in-out property <bool> scorecard_tray: true;
        in-out property <bool> scorecard_notify: false;
        in-out property <bool> scorecard_clear_confirm: false;
        in-out property <bool> network_graph_overlay_enabled: true;
        in-out property <bool> network_graph_notify: false;
        callback blacklist_delete(int);
        callback blacklist_toggle(int);
        callback threat_firewall_toggled(bool);
        callback threat_forward_exceptions_changed(string);
        callback dns_bypass_toggled(bool);
        callback dns_bypass_block_doh_toggled(bool);
        callback dns_bypass_exceptions_changed(string);
        callback import_blacklist_file();
        callback import_blacklist_url();
        callback download_geoip();
        callback import_geoip_file();
        callback refresh_ui();
        callback load_recommended_security();
        callback security_update_selected(int);
        callback update_blacklists_now();
        callback adblock_save_personal(bool);
        callback adblock_import_personal(bool);
        callback adblock_export_personal(bool);
        callback adblock_download_defaults();
        callback adblock_update_all();
        callback adblock_import_url();
        callback adblock_import_file();
        callback adblock_add_suggested(int);
        callback adblock_suggested_group_toggled(string);
        callback adblock_remove_list(int);
        callback adblock_update_list(int);
        callback adblock_list_toggled(int, bool);
        callback adblock_update_selected(int);
        callback adblock_block_answer_selected(int);
        callback adblock_query_log_selected(int);
        callback adblock_encrypted_dns_selected(int);
        callback adblock_encrypted_apply_custom();
        callback adblock_encrypted_fallback_toggled(bool);
        callback adblock_encrypted_test();
        callback adblock_captive_portal();
        callback catalog_sources_requested();
        callback export_user_catalog();
        callback import_user_catalog();
        callback import_catalog_file();
        callback history_selected(int);
        callback prefer_builtin_icons_changed(bool);
        callback show_brand_logos_changed(bool);
        callback export_history();
        callback import_history();
        callback clear_history();
        callback export_csv_report();
        callback export_catalog_report();
        callback home_location_changed(string);
        callback notify_favorites_changed(bool);
        callback notify_malware_changed(bool);
        callback notify_blacklist_changed(bool);
        callback notify_adblock_changed(bool);
        callback notify_firewall_changed(bool);
        callback notify_dns_changed(bool);
        callback notify_protection_changed(bool);
        callback notify_ads_summary_changed(bool);
        callback notify_connection_timeouts_changed(bool);
        callback notify_program_changed_changed(bool);
        callback notify_firewall_rollback_changed(bool);
        callback notify_forwarded_device_changed(bool);
        callback notify_connection_waiting_changed(bool);
        callback notify_inbound_blocked_changed(bool);
        callback notify_list_update_failed_changed(bool);
        callback notify_adblock_pause_changed(bool);
        callback notify_hide_names_changed(bool);
        callback sound_alerts_changed(bool);
        callback test_alert_sound();
        callback capture_enabled_changed(bool);
        callback process_aliases_changed(string);
        callback runtime_processes_changed(string);
        callback helper_processes_changed(string);
        callback flow_collector_toggled(bool);
        callback flow_collector_port_changed(string);
        callback lan_discovery_toggled(bool);
        callback lan_discovery_interface_toggled(int, bool);
        callback lan_discovery_scan_now();
        callback lan_discovery_stop_scan();
        callback lan_discovery_interval_selected(int);
        callback lan_discovery_retention_selected(int);
        callback lan_discovery_export_devices();
        callback lan_discovery_clear_devices();
        callback tray_backend_selected(int);
        callback scorecard_learn_changed(bool);
        callback scorecard_days_selected(int);
        callback scorecard_clear_learned();
        callback scorecard_reset_suggestions();
        callback scorecard_tray_changed(bool);
        callback scorecard_notify_changed(bool);
        callback network_graph_overlay_toggled(bool);
        callback network_graph_notify_changed(bool);
        callback assistant_review_changed(bool);
        callback assistant_learn_changed(bool);
        callback assistant_sensitivity_selected(int);
        callback assistant_group_toggled(int, bool);
        callback assistant_unmute_requested(string);
        callback assistant_confirm_pending_mute();
        callback assistant_cancel_pending_mute();
        callback assistant_clear_learned();
        callback assistant_restore_dismissed();
        callback assistant_reset_data();

        padding: 10px;
        spacing: 10px;


        Panel {
            width: 198px;
            VerticalLayout {
                padding: 9px;
                spacing: 5px;
                Text {
                    height: 34px;
                    text: "Settings";
                    color: ItSpaceTheme.foreground;
                    font-size: 15px;
                    font-weight: 700;
                    vertical-alignment: center;
                }
                for item[index] in root.settings_titles: SettingsNavButton {
                    title: item;
                    selected: root.settings_category_safe == index;
                    clicked => { root.settings_category = index; root.refresh_ui(); }
                }
                Rectangle { vertical-stretch: 1; }
                Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.9); }
                Text {
                    height: 52px;
                    text: "Preferences and local data remain on this machine. Threat feeds are downloaded as lists only.";
                    color: ItSpaceTheme.foreground.transparentize(0.36);
                    font-size: 13px;
                    wrap: word-wrap;
                }
            }
        }

        Panel {
            horizontal-stretch: 1;
            clip: true;
            VerticalLayout {
                HorizontalLayout {
                    height: 50px;
                    padding-left: 14px;
                    padding-right: 14px;
                    VerticalLayout {
                        horizontal-stretch: 1;
                        spacing: 2px;
                        Rectangle { height: 8px; }
                        Text {
                            text: root.settings_titles[root.settings_category_safe];
                            color: ItSpaceTheme.foreground;
                            font-size: 15px;
                            font-weight: 700;
                        }
                        Text {
                            text: root.settings_subtitles[root.settings_category_safe];
                            color: ItSpaceTheme.foreground.transparentize(0.36);
                            font-size: 13px;
                            overflow: elide;
                        }
                    }
                }
                Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.9); }
                ScrollView {
                    vertical-stretch: 1;
                    horizontal-stretch: 1;
                    VerticalLayout {
                        padding: 12px;
                        spacing: 9px;

                        if root.settings_category_safe == 0: VerticalLayout {
                            spacing: 9px;
                            Rectangle {
                                height: 82px;
                                border-radius: 12px;
                                clip: true;
                                Image {
                                    source: @image-url("../assets/it-space-banner.png");
                                    width: parent.width;
                                    height: parent.height;
                                    image-fit: contain;
                                    image-rendering: smooth;
                                }
                            }

                            if root.tray_backend_visible: Panel {
                                height: 146px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Tray icon"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Backend"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 190px;
                                            model: ["Auto", "Modern (StatusNotifier)", "Legacy (XEmbed)"];
                                            current-index <=> root.tray_backend_index;
                                            selected(_) => { root.tray_backend_selected(self.current-index); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: "Auto uses a legacy X11/XEmbed tray when one is available, which gives direct left-click activation on GNOME/Zorin; otherwise it uses the modern StatusNotifier protocol. Changing the backend takes effect after restarting Space Net Monitor.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 640px;
                                VerticalLayout {
                                    padding: 12px;
                                    spacing: 10px;
                                    HorizontalLayout {
                                        spacing: 8px;
                                        VerticalLayout {
                                            horizontal-stretch: 1;
                                            spacing: 3px;
                                            Text { text: "Desktop notifications"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                            Text {
                                                text: "Choose which event categories may raise desktop notifications. Alerts are always written to Events. Repeat notifications are grouped by event and silenced for five minutes.";
                                                color: ItSpaceTheme.foreground.transparentize(0.3);
                                                font-size: 14px;
                                                wrap: word-wrap;
                                            }
                                        }
                                        ToolbarButton { text: "Test sound"; clicked => { root.test_alert_sound(); } }
                                    }

                                    Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.9); }

                                    VerticalLayout {
                                        spacing: 6px;
                                        Text { text: "Delivery & privacy"; color: ItSpaceTheme.accent; font-size: 14px; font-weight: 700; }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Sound";
                                                checked: root.sound_alerts;
                                                toggled(value) => { root.sound_alerts = value; root.sound_alerts_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "Hide application and host names";
                                                checked: root.notify_hide_names;
                                                toggled(value) => { root.notify_hide_names = value; root.notify_hide_names_changed(value); }
                                            }
                                        }
                                    }

                                    VerticalLayout {
                                        spacing: 6px;
                                        Text { text: "Security alerts"; color: ItSpaceTheme.accent; font-size: 14px; font-weight: 700; }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Favorites";
                                                checked: root.notify_favorites;
                                                toggled(value) => { root.notify_favorites = value; root.notify_favorites_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "Threat indicators";
                                                checked: root.notify_blacklist;
                                                toggled(value) => { root.notify_blacklist = value; root.notify_blacklist_changed(value); }
                                            }
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Malware/phishing DNS";
                                                checked: root.notify_malware;
                                                toggled(value) => { root.notify_malware = value; root.notify_malware_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "Encrypted DNS";
                                                checked: root.notify_dns;
                                                toggled(value) => { root.notify_dns = value; root.notify_dns_changed(value); }
                                            }
                                        }
                                    }

                                    VerticalLayout {
                                        spacing: 6px;
                                        Text { text: "Firewall"; color: ItSpaceTheme.accent; font-size: 14px; font-weight: 700; }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Connection waiting";
                                                checked: root.notify_connection_waiting;
                                                toggled(value) => { root.notify_connection_waiting = value; root.notify_connection_waiting_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "Prompt timeouts";
                                                checked: root.notify_connection_timeouts;
                                                toggled(value) => { root.notify_connection_timeouts = value; root.notify_connection_timeouts_changed(value); }
                                            }
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Inbound blocked";
                                                checked: root.notify_inbound_blocked;
                                                toggled(value) => { root.notify_inbound_blocked = value; root.notify_inbound_blocked_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "Rule rollback";
                                                checked: root.notify_firewall_rollback;
                                                toggled(value) => { root.notify_firewall_rollback = value; root.notify_firewall_rollback_changed(value); }
                                            }
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Program changed";
                                                checked: root.notify_program_changed;
                                                toggled(value) => { root.notify_program_changed = value; root.notify_program_changed_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "Firewall extras";
                                                checked: root.notify_firewall;
                                                toggled(value) => { root.notify_firewall = value; root.notify_firewall_changed(value); }
                                            }
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "New LAN device";
                                                checked: root.notify_forwarded_device;
                                                toggled(value) => { root.notify_forwarded_device = value; root.notify_forwarded_device_changed(value); }
                                            }
                                            Text { horizontal-stretch: 1; text: "Shared by graph and forwarded-path detection with cooldown deduplication. IP/MAC identifiers are not proof of device identity."; color: ItSpaceTheme.foreground.transparentize(0.38); font-size: 14px; vertical-alignment: center; overflow: elide; }
                                        }
                                    }

                                    VerticalLayout {
                                        spacing: 6px;
                                        Text { text: "Adblock & protection"; color: ItSpaceTheme.accent; font-size: 14px; font-weight: 700; }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Ads daily summary";
                                                checked: root.notify_ads_summary;
                                                toggled(value) => { root.notify_ads_summary = value; root.notify_ads_summary_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "List update failed";
                                                checked: root.notify_list_update_failed;
                                                toggled(value) => { root.notify_list_update_failed = value; root.notify_list_update_failed_changed(value); }
                                            }
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Adblock pause/resume";
                                                checked: root.notify_adblock_pause;
                                                toggled(value) => { root.notify_adblock_pause = value; root.notify_adblock_pause_changed(value); }
                                            }
                                            NotificationSwitch {
                                                text: "Adblock extras";
                                                checked: root.notify_adblock;
                                                toggled(value) => { root.notify_adblock = value; root.notify_adblock_changed(value); }
                                            }
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            NotificationSwitch {
                                                text: "Protection state";
                                                checked: root.notify_protection;
                                                toggled(value) => { root.notify_protection = value; root.notify_protection_changed(value); }
                                            }
                                            Rectangle { width: 320px; horizontal-stretch: 1; }
                                        }
                                    }

                                    Text {
                                        text: "Privacy: Hide names removes application, host and endpoint names from desktop notifications. Sound uses the operating-system audio player when available.";
                                        color: ItSpaceTheme.foreground.transparentize(0.24);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 220px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Process attribution customization"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Text {
                                        text: "Optional comma-separated rules. Aliases use pattern=Display Name and support * wildcards. Runtime names are interpreters whose first script argument becomes the application name. Helper names are attributed as parent via helper when a useful parent exists.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        Text { text: "Aliases"; width: 94px; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            height: 30px;
                                            placeholder-text: "devin*=Devin, buildbot*=Buildbot";
                                            text <=> root.process_aliases_text;
                                            edited(text) => { root.process_aliases_changed(text); }
                                        }
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        Text { text: "Interpreters"; width: 94px; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            height: 30px;
                                            placeholder-text: "custom-python, worker-runtime";
                                            text <=> root.runtime_processes_text;
                                            edited(text) => { root.runtime_processes_changed(text); }
                                        }
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        Text { text: "Helpers"; width: 94px; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            height: 30px;
                                            placeholder-text: "curl, update-helper";
                                            text <=> root.helper_processes_text;
                                            edited(text) => { root.helper_processes_changed(text); }
                                        }
                                    }
                                }
                            }
                        }

                        if root.settings_category_safe == 1: VerticalLayout {
                            spacing: 9px;
                            Panel {
                                height: 126px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Monitored interface"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: root.selected_interface_text; color: ItSpaceTheme.accent; font-size: 14px; font-weight: 700; vertical-alignment: center; }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: "Use the multi-select interface dropdown in Intelligence to choose one or more adapters. All selects every adapter; None samples no interface traffic. Connection sockets remain system-wide, while bandwidth charts use the union of selected interfaces.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 202px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Packet capture"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; vertical-alignment: center; horizontal-stretch: 1; }
                                        ToolbarSwitch {
                                            text: "Enabled";
                                            checked: root.capture_enabled;
                                            toggled(value) => {
                                                root.capture_enabled = value;
                                                root.capture_enabled_changed(value);
                                            }
                                        }
                                    }
                                    SelectableText { text: root.capture_status_text; color: ItSpaceTheme.accent; font-size: 14px; font-weight: 700; height: 23px; single-line: true; wrap: no-wrap; }
                                    SelectableText { text: root.capture_stats_text; color: ItSpaceTheme.foreground.transparentize(0.18); font-size: 14px; height: 21px; single-line: true; wrap: no-wrap; }
                                    Text {
                                        text: "Capture uses the operating-system libpcap/Npcap library. When permission is required, enabling capture opens the operating system’s administrator/authentication prompt inside the application flow; no terminal command is needed. Attributed download/upload bytes appear in connection and application details. TLS names, HTTP metadata, and DNS-over-TCP answers are recovered even when packets split them across segments; the elevation prompt re-runs for each session rather than installing a persistent privileged component.";
                                        color: ItSpaceTheme.foreground;
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }



                            Panel {
                                height: 216px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "NetFlow / IPFIX collector"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 12px;
                                        ToolbarSwitch {
                                            text: "Listen";
                                            checked: root.flow_collector_enabled;
                                            toggled(value) => {
                                                root.flow_collector_enabled = value;
                                                root.flow_collector_toggled(value);
                                            }
                                        }
                                        Text { text: "UDP port"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            width: 82px;
                                            height: 30px;
                                            text <=> root.flow_collector_port;
                                            edited(text) => { root.flow_collector_port_changed(text); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    SelectableText { text: root.flow_status_text; color: ItSpaceTheme.accent; font-size: 14px; font-weight: 700; height: 23px; single-line: true; wrap: no-wrap; }
                                    SelectableText { text: root.flow_stats_text; color: ItSpaceTheme.foreground.transparentize(0.18); font-size: 14px; height: 20px; single-line: true; wrap: no-wrap; }
                                    Text {
                                        text: root.flow_recent_text.is-empty ? "No router flows decoded yet. NetFlow v5/v9 and IPFIX are supported; flow input is off by default because it opens a UDP listener." : root.flow_recent_text;
                                        color: ItSpaceTheme.foreground.transparentize(0.25);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }
                        }

                        if root.settings_category_safe == 6: VerticalLayout {
                            spacing: 9px;
                            Panel {
                                height: 438px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "LAN device discovery"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; vertical-alignment: center; horizontal-stretch: 1; }
                                        ToolbarSwitch {
                                            text: "Active";
                                            checked: root.lan_discovery_active;
                                            toggled(value) => { root.lan_discovery_toggled(value); }
                                        }
                                        AppButton { text: "Scan now"; clicked => { root.lan_discovery_scan_now(); } }
                                        AppButton { text: "Stop"; clicked => { root.lan_discovery_stop_scan(); } }
                                    }
                                    SelectableText { text: root.lan_discovery_status_text; color: ItSpaceTheme.accent; font-size: 13px; font-weight: 700; height: 21px; single-line: true; wrap: no-wrap; }
                                    SelectableText { text: root.lan_discovery_progress_text; color: ItSpaceTheme.foreground.transparentize(0.2); font-size: 14px; height: 20px; single-line: true; wrap: no-wrap; }
                                    Text {
                                        text: "Passive discovery is the default and uses only the neighbour table plus mDNS. Active mode is opt-in, never scans public ranges, and is limited to directly attached RFC1918, ULA, or link-local networks (at most one /24-equivalent per interface). Probes are unprivileged ICMP echo where the OS permits it, short TCP connects to common ports, and SSDP/UPnP M-SEARCH. Scan only networks you own or administer. Results, hostnames, and MAC addresses stay local.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Automatic scan"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 100px;
                                            model: ["Off", "5 min", "15 min", "30 min", "60 min"];
                                            current-index <=> root.lan_discovery_interval_index;
                                            selected(_) => { root.lan_discovery_interval_selected(self.current-index); }
                                        }
                                        Text { text: "Offline retention"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 104px;
                                            model: ["7 days", "30 days", "90 days", "Keep"];
                                            current-index <=> root.lan_discovery_retention_index;
                                            selected(_) => { root.lan_discovery_retention_selected(self.current-index); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                        AppButton { text: "Export devices"; clicked => { root.lan_discovery_export_devices(); } }
                                        AppButton { text: "Clear devices"; clicked => { root.lan_discovery_clear_devices(); } }
                                    }
                                    Text { text: "Per-interface scan switches"; color: ItSpaceTheme.foreground.transparentize(0.22); font-size: 14px; font-weight: 700; }
                                    Rectangle {
                                        height: 116px;
                                        border-radius: 7px;
                                        border-width: 1px;
                                        border-color: ItSpaceTheme.control-border;
                                        background: ItSpaceTheme.foreground.transparentize(0.975);
                                        clip: true;
                                        ListView {
                                            width: parent.width;
                                            height: parent.height;
                                            for row[index] in root.lan_discovery_interface_rows: Rectangle {
                                                height: 38px;
                                                background: scan_row_touch.has-hover ? ItSpaceTheme.foreground.transparentize(0.95) : transparent;
                                                scan_row_touch := TouchArea { mouse-cursor: pointer; }
                                                HorizontalLayout {
                                                    padding-left: 7px;
                                                    padding-right: 7px;
                                                    spacing: 7px;
                                                    ToolbarSwitch {
                                                        text: "scan";
                                                        checked: row.selected;
                                                        toggled(value) => { root.lan_discovery_interface_toggled(index, value); }
                                                    }
                                                    Rectangle {
                                                        width: 128px;
                                                        background: transparent;
                                                        clip: true;
                                                        Text { text: row.name; width: parent.width; height: parent.height; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 700; vertical-alignment: center; overflow: elide; }
                                                    }
                                                    Text {
                                                        text: row.addresses;
                                                        horizontal-stretch: 1;
                                                        color: ItSpaceTheme.foreground.transparentize(0.32);
                                                        font-size: 14px;
                                                        vertical-alignment: center;
                                                        overflow: elide;
                                                    }
                                                    Text {
                                                        text: row.rate;
                                                        width: 205px;
                                                        color: ItSpaceTheme.foreground.transparentize(0.42);
                                                        font-size: 14px;
                                                        vertical-alignment: center;
                                                        overflow: elide;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            Panel {
                                height: 218px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Network graph"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        ToolbarSwitch {
                                            text: "Traffic overlay";
                                            checked: root.network_graph_overlay_enabled;
                                            toggled(value) => { root.network_graph_overlay_enabled = value; root.network_graph_overlay_toggled(value); }
                                        }
                                        NotificationSwitch {
                                            text: "New device joined";
                                            checked: root.network_graph_notify;
                                            toggled(value) => { root.network_graph_notify = value; root.network_graph_notify_changed(value); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: "The graph shows only devices visible on networks directly attached to this computer. Logical lines are not physical wiring: switches, access-point topology, upstream routers, and other subnets cannot be inferred. Type labels are local guesses with confidence unless overridden. Dragged node positions are stored locally; automatic layout is deterministic.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    Text {
                                        text: "Device-joined notification is optional and off by default. When enabled, the first inventory observed while it is on is a baseline; later first sightings create a local Events row, and graph plus forwarded-path observations share one cooldown-deduplicated desktop notification. IP/MAC addresses are network identifiers, never proof of physical identity.";
                                        color: ItSpaceTheme.foreground.transparentize(0.32);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }
                        }

                        if root.settings_category_safe == 7: VerticalLayout {
                            spacing: 9px;
                            Panel {
                                height: 282px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Assistant review"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    NotificationSwitch {
                                        text: "Review";
                                        checked: root.assistant_review_enabled;
                                        toggled(value) => { root.assistant_review_enabled = value; root.assistant_review_changed(value); }
                                    }
                                    NotificationSwitch {
                                        text: "Learn normal behaviour";
                                        checked: root.assistant_learn_enabled;
                                        toggled(value) => { root.assistant_learn_enabled = value; root.assistant_learn_changed(value); }
                                    }
                                    Text {
                                        text: "Review and learning are on by default. Review uses firewall, adblock, scorecard, TLS, and network-inventory facts already held by this application, plus bounded metadata-only checks of firewall-rule program paths on the review worker; it is deterministic, local, never reads file contents or hashes those files for review, and never uploads network data. Turning Review off stops new reviews and hides stale results. Learning records normal application destinations, connection counts, hourly byte totals when capture evidence exists, file size/modified time, application network-use/port/country history, and inventory-device history locally; it also keeps bounded memory-only rolling short-rate connection windows that are never written to SQLite. Turning it off stops new learning, clears those rolling windows, and keeps existing rows until cleared.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    SelectableText {
                                        text: root.assistant_settings_status_text;
                                        color: ItSpaceTheme.accent;
                                        font-size: 13px;
                                        height: 46px;
                                        wrap: word-wrap;
                                    }
                                    Text {
                                        text: "Adjust buttons open existing editors or settings surfaces with deterministic fact prefill only. The Assistant never applies a change by itself; use each editor's normal preview, Save, Apply, safe-apply confirmation, or the separate Confirm mute step.";
                                        color: ItSpaceTheme.foreground.transparentize(0.3);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 428px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Sensitivity and finding groups"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Sensitivity"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 130px;
                                            model: ["Low", "Normal", "High"];
                                            border-width: root.assistant_settings_focus == 1 ? 2px : 1px;
                                            border-color: root.assistant_settings_focus == 1 ? ItSpaceTheme.accent : ItSpaceTheme.control-border;
                                            current-index <=> root.assistant_sensitivity_index;
                                            init => {
                                                if root.assistant_settings_focus == 1 {
                                                    self.focus();
                                                }
                                            }
                                            selected(_) => { root.assistant_sensitivity_selected(self.current-index); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: "Sensitivity scales the centralized detection thresholds in thresholds.rs only: direct count, age, duration, share, and port-span thresholds double at Low and halve at High; inverse-direction confidence, renewal-warning, and recency windows scale oppositely. It never changes fact collection, severity ordering, enforcement, or card wording. At Low, the purely informational cards stay hidden: this is active for the dual-use/remote-access catalog cards and the purpose series. Evidence windows written into card text, sample-size minimums, and list-parser shape limits are fixed and never scale.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    Text { text: "Finding groups"; color: root.assistant_settings_focus == 2 ? ItSpaceTheme.accent : ItSpaceTheme.foreground.transparentize(0.22); font-size: 14px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        VerticalLayout {
                                            spacing: 5px;
                                            horizontal-stretch: 1;
                                            for label[index] in ["Rules", "Threats", "DNS", "Network", "TLS"]: NotificationSwitch {
                                                text: label;
                                                checked: root.assistant_group_enabled[index];
                                                toggled(value) => { root.assistant_group_toggled(index, value); }
                                            }
                                        }
                                        VerticalLayout {
                                            spacing: 5px;
                                            horizontal-stretch: 1;
                                            for label[index] in ["Catalog", "Protocol", "Baseline", "Purpose", "Hygiene"]: NotificationSwitch {
                                                text: label;
                                                checked: root.assistant_group_enabled[index + 5];
                                                toggled(value) => { root.assistant_group_toggled(index + 5, value); }
                                            }
                                        }
                                    }
                                    Text {
                                        text: "An unchecked group is not emitted at all: its findings are filtered before first-seen state and coverage are stored, exactly as if the evaluator had not produced them. Catalog, Baseline, Purpose, and the wired DT27b Network/Rules batch cards are active. Protocol and Hygiene are honest no-ops in this build because their evaluators or required fact plumbing are not implemented, or their rows are explicitly deferred or pending wiring.";
                                        color: ItSpaceTheme.foreground.transparentize(0.3);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 382px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Local assistant data"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    SelectableText {
                                        text: root.assistant_data_status_text;
                                        color: ItSpaceTheme.accent;
                                        font-size: 13px;
                                        height: 38px;
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        AppButton {
                                            text: "Restore dismissed";
                                            enabled: root.assistant_restore_dismissed_enabled;
                                            clicked => { root.assistant_restore_dismissed(); }
                                        }
                                        AppButton {
                                            text: root.assistant_reset_confirm ? "Confirm reset" : "Reset assistant data";
                                            destructive: true;
                                            clicked => { root.assistant_reset_data(); }
                                        }
                                        AppButton {
                                            text: root.assistant_clear_learned_confirm ? "Confirm clear" : "Clear learned data";
                                            destructive: true;
                                            clicked => { root.assistant_clear_learned(); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: root.assistant_reset_confirm ? "Click Confirm reset again within a few seconds to erase assistant dismissals, app mutes, learned baseline rows, network-history rows, daily DNS/threat-counter rows, status-history rows, memory-only rolling observations, any residual legacy cached rows, feedback, coverage, and first-seen state on this computer. Settings and unrelated user data are kept." : root.assistant_clear_learned_confirm ? "Click Confirm clear again within a few seconds to erase learned normal-behaviour baseline rows, network-history rows, daily DNS/threat counters, assistant status history, and memory-only rolling observations on this computer. Review dismissals, feedback, coverage, settings, and unrelated user data are kept." : "Restore dismissed removes every stored finding dismissal and app mute so suppressed findings can appear again after the next review. Reset asks for confirmation and erases assistant-local tables; it does not remove settings, history, firewall rules, scorecard data, or other user data. Clear learned data asks for confirmation and removes the normal-behaviour baseline, network history, daily DNS/threat counters, assistant status history, and memory-only rolling observations.";
                                        color: root.assistant_reset_confirm ? ItSpaceTheme.warning-text : root.assistant_clear_learned_confirm ? ItSpaceTheme.warning-text : ItSpaceTheme.foreground.transparentize(0.3);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    Text {
                                        text: "Retention is local and automatic: learned destinations are kept at most 30 days, hourly baseline totals at most 14 days, application/port network history at most 90 days, inventory-device history at most 180 days, daily DNS/threat counters at most 7 days, feedback at most 365 days, and assistant content is bounded at 10 MiB of logical SQLite content. Rolling short-rate observations are process memory only, have no SQLite retention, and are cleared when learning is turned off, learned data is cleared, Assistant data is reset, or the app exits. Historical generated-text cache rows are deleted by the one-time deterministic-Assistant startup cleanup. If that bound is reached, any residual regenerable legacy cache rows are evicted first, then oldest learned-baseline rows, oldest network-history rows, oldest daily-counter rows, oldest status-history rows, oldest feedback, derived coverage/first-seen state, the least persistent dismissals, and finally the oldest app mutes. Assistant baselines, network history, daily counters, status history, memory-only rolling observations, feedback, coverage, dismissals, and app mutes never leave this device.";
                                        color: ItSpaceTheme.foreground.transparentize(0.36);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }
                            Panel {
                                height: 240px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Muted applications"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Text {
                                        text: "Mute for this app stores a normalized basename-based application key after an explicit click and hides exact-key findings across destinations. It is not signature-proof identity and never changes firewall, catalog, Scorecard, or general settings. Unmute removes only that one stored key; findings can appear again after the next review.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    if root.assistant_pending_mute_visible: Rectangle {
                                        height: 82px;
                                        border-radius: 7px;
                                        border-width: 2px;
                                        border-color: ItSpaceTheme.accent;
                                        background: ItSpaceTheme.accent.transparentize(0.92);
                                        VerticalLayout {
                                            padding: 7px;
                                            spacing: 5px;
                                            Text {
                                                text: "Confirm application mute: " + root.assistant_pending_mute_display;
                                                color: ItSpaceTheme.foreground;
                                                font-size: 14px;
                                                font-weight: 700;
                                                overflow: elide;
                                            }
                                            Text {
                                                text: root.assistant_pending_mute_detail;
                                                color: ItSpaceTheme.foreground.transparentize(0.18);
                                                font-size: 14px;
                                                wrap: word-wrap;
                                            }
                                            HorizontalLayout {
                                                spacing: 7px;
                                                AppButton {
                                                    text: "Confirm mute";
                                                    prominent: true;
                                                    compact: true;
                                                    clicked => { root.assistant_confirm_pending_mute(); }
                                                }
                                                AppButton {
                                                    text: "Cancel";
                                                    compact: true;
                                                    clicked => { root.assistant_cancel_pending_mute(); }
                                                }
                                                Rectangle { horizontal-stretch: 1; }
                                            }
                                        }
                                    }
                                    if root.assistant_muted_rows.length == 0: Text {
                                        text: "No applications are muted.";
                                        color: ItSpaceTheme.foreground.transparentize(0.3);
                                        font-size: 13px;
                                        wrap: word-wrap;
                                    }
                                    if root.assistant_muted_rows.length > 0: Rectangle {
                                        vertical-stretch: 1;
                                        border-radius: 7px;
                                        border-width: 1px;
                                        border-color: ItSpaceTheme.control-border;
                                        clip: true;
                                        ScrollView {
                                            VerticalLayout {
                                                padding: 6px;
                                                spacing: 4px;
                                                for row in root.assistant_muted_rows: HorizontalLayout {
                                                    spacing: 7px;
                                                    Text {
                                                        text: row.display;
                                                        color: ItSpaceTheme.foreground;
                                                        font-size: 14px;
                                                        vertical-alignment: center;
                                                        horizontal-stretch: 1;
                                                        overflow: elide;
                                                    }
                                                    AppButton {
                                                        text: "Unmute";
                                                        enabled: row.app_key != "";
                                                        clicked => { root.assistant_unmute_requested(row.app_key); }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if root.settings_category_safe == 2: VerticalLayout {
                            spacing: 9px;
                            Panel {
                                height: 194px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Offline GeoIP and ASN databases"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Text {
                                        text: "Databases are stored locally and queried offline. Download the free DB-IP Lite country and ASN databases, or import compatible MMDB files. No destination addresses are sent to a lookup service.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        AppButton { text: "Download / update DB-IP Lite"; clicked => { root.download_geoip(); } }
                                        AppButton { text: "Import MMDB file"; clicked => { root.import_geoip_file(); } }
                                        AppButton { text: "Data sources"; clicked => { root.catalog_sources_requested(); } }
                                        LineEdit {
                                            width: 150px;
                                            height: 30px;
                                            placeholder-text: "Home lat,lon";
                                            text <=> root.home_location_text;
                                            edited(text) => { root.home_location_changed(text); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    SelectableText {
                                        text: "Status: country " + root.geo_country_status + " · ASN " + root.geo_asn_status + " · attribution: IP Geolocation by DB-IP, CC BY 4.0 — https://db-ip.com";
                                        color: ItSpaceTheme.foreground.transparentize(0.25);
                                        font-size: 14px;
                                        height: 38px;
                                    }
                                }
                            }

                            Panel {
                                height: 356px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Threat intelligence import"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Text {
                                        text: "The permissively licensed Phishing.Database starter feed is bundled for offline use and refreshed upstream. Add one domain per line, hosts-file entries, plain IP addresses, CIDR ranges, or IP:port pairs. Matching is local-only; no connection data leaves this machine. Feeds added by URL download indicator lists directly to this machine only — you are responsible for reviewing each source's license and terms first; restricted sources such as Feodo, OpenPhish, and Phishunt are not preselected for that reason. Optional daemon enforcement drops numeric indicators for local outbound, inbound, and routed traffic (compile-checked but not runtime-validated on Windows/macOS). When the firewall is enabled, domains are exact-name/subdomain blocks if the daemon resolver (adblock/encrypted DNS) or TLS inspection is active; direct-IP and other-DNS bypasses remain; noncanonical feed rows are skipped. High-priority host exceptions apply to numeric output rules and user inbound rules are inbound exceptions. Optional routed exceptions below skip threat drops only for forwarded traffic from the listed sources — they never weaken local enforcement or the forwarding policy. Already-established local connections are not retroactively covered on Linux/Windows; Linux records per-indicator blocked-history rows, while compile-checked Windows/macOS attribution updates hit/use counts without those detailed event rows.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            height: 30px;
                                            placeholder-text: "https://example.org/blocklist.txt";
                                            text <=> root.blacklist_url_text;
                                        }
                                        AppButton { text: "Add URL"; clicked => { root.import_blacklist_url(); } }
                                        AppButton { text: "Import file"; clicked => { root.import_blacklist_file(); } }
                                        AppButton { text: "Recommended"; clicked => { root.load_recommended_security(); } }
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        Text { text: "Automatic updates"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 100px;
                                            model: ["Off", "Hourly", "Daily", "Weekly"];
                                            current-index <=> root.security_update_index;
                                            selected(_) => { root.security_update_selected(self.current-index); }
                                        }
                                        AppButton { text: "Update URL lists now"; clicked => { root.update_blacklists_now(); } }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        NotificationSwitch {
                                            text: "Firewall/DNS-enforce threat indicators";
                                            checked: root.threat_firewall_enabled;
                                            toggled(value) => { root.threat_firewall_enabled = value; root.threat_firewall_toggled(value); }
                                        }
                                        Text {
                                            horizontal-stretch: 1;
                                            text: root.threat_firewall_status;
                                            color: ItSpaceTheme.foreground.transparentize(0.18);
                                            font-size: 13px;
                                            vertical-alignment: center;
                                            wrap: word-wrap;
                                        }
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        Text { width: 136px; text: "Routed exceptions"; color: ItSpaceTheme.foreground.transparentize(0.18); font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            height: 30px;
                                            placeholder-text: "source IP/CIDR [| if=eth0 | mac=02:11:22:33:44:55], comma separated";
                                            text <=> root.threat_forward_exceptions_text;
                                            edited(text) => { root.threat_forward_exceptions_changed(text); }
                                        }
                                    }
                                    Text {
                                        text: "Linux only: forwarded (routed) traffic from these sources skips threat drops; the forwarding policy and local enforcement still apply. `if=`/`mac=` pins tighten matching but are not spoof-proof device identity.";
                                        color: ItSpaceTheme.foreground.transparentize(0.35);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 326px;
                                VerticalLayout {
                                    padding: 8px;
                                    spacing: 4px;
                                    Text { text: "Threat indicators"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        height: 25px;
                                        padding-left: 8px;
                                        padding-right: 8px;
                                        spacing: 8px;
                                        HeaderText { text: "Type"; width: 76px; font-size: 13px; }
                                        HeaderText { text: "Indicator"; horizontal-stretch: 1; font-size: 13px; }
                                        HeaderText { text: "Source"; width: 132px; font-size: 13px; }
                                        HeaderText { text: "Used"; width: 48px; font-size: 13px; }
                                        HeaderText { text: "Last used"; width: 124px; font-size: 13px; }
                                        HeaderText { text: ""; width: 144px; }
                                    }
                                    Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.25); }
                                    ListView {
                                        vertical-stretch: 1;
                                        for row in root.blacklist_rows: Rectangle {
                                            height: 31px;
                                            border-radius: 5px;
                                            background: transparent;
                                            opacity: row.enabled ? 1.0 : 0.48;
                                            HorizontalLayout {
                                                padding-left: 8px;
                                                padding-right: 8px;
                                                spacing: 8px;
                                                RowText { text: row.kind; width: 76px; color: #f2555a; font-size: 14px; }
                                                SelectableText { text: row.value; horizontal-stretch: 1; font-size: 14px; single-line: true; wrap: no-wrap; }
                                                RowText { text: row.source; width: 132px; color: ItSpaceTheme.foreground.transparentize(0.18); font-size: 14px; }
                                                RowText { text: row.usage; width: 48px; color: ItSpaceTheme.foreground.transparentize(0.22); font-size: 14px; }
                                                RowText { text: row.last_used; width: 124px; color: ItSpaceTheme.foreground.transparentize(0.18); font-size: 14px; }
                                                TableActionButton {
                                                    label: row.enabled ? "Disable" : "Enable";
                                                    action_color: row.enabled ? ItSpaceTheme.foreground : ItSpaceTheme.accent;
                                                    clicked => { root.blacklist_toggle(row.id); }
                                                }
                                                TableActionButton {
                                                    label: "Remove";
                                                    action_color: #c94452;
                                                    clicked => { root.blacklist_delete(row.id); }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }


                        if root.settings_category_safe == 3: VerticalLayout {
                            alignment: start;
                            spacing: 9px;
                            Panel {
                                VerticalLayout {
                                    alignment: start;
                                    padding-left: 11px;
                                    padding-right: 14px;
                                    padding-top: 11px;
                                    padding-bottom: 11px;
                                    spacing: 7px;
                                    Text { text: "Recommended permissively licensed lists"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    SettingsParagraph {
                                        text: "StevenBlack unified hosts (MIT) and Phishing.Database active domains (MIT) ship as compressed first-run snapshots and are then refreshed directly by this machine. GPL or commercially restricted lists are not preselected. Downloaded data is passed to the daemon; connection data is never uploaded.";
                                        color: ItSpaceTheme.foreground.transparentize(0.2);
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        if !root.adblock_daemon_available: ToolbarButton {
                                            text: root.adblock_installing ? "Installing…" : "Install service";
                                            prominent: true;
                                            enabled: !root.adblock_installing && !root.adblock_uninstalling;
                                            clicked => {
                                                if !root.adblock_installing && !root.adblock_uninstalling {
                                                    root.adblock_install_open = true;
                                                }
                                            }
                                        }
                                        ToolbarButton {
                                            text: root.adblock_uninstalling ? root.protection_service_text.action_uninstalling : root.protection_service_text.action_uninstall;
                                            destructive: true;
                                            enabled: root.daemon_service_install_state_known && root.daemon_service_installed && !root.adblock_uninstalling && !root.adblock_installing;
                                            clicked => { root.adblock_uninstall_open = true; }
                                        }
                                        ToolbarButton { text: "Refresh defaults"; clicked => { root.adblock_download_defaults(); } }
                                        ToolbarButton { text: "Update all"; clicked => { root.adblock_update_all(); } }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            height: 32px;
                                            placeholder-text: "https://example.org/blocklist.txt";
                                            text <=> root.adblock_url_text;
                                        }
                                        ToolbarButton { text: "Add URL"; clicked => { root.adblock_import_url(); } }
                                        ToolbarButton { text: "Add file"; clicked => { root.adblock_import_file(); } }
                                    }
                                    Text {
                                        text: root.protection_service_state_hint_text;
                                        color: ItSpaceTheme.foreground.transparentize(0.34);
                                        font-size: 13px;
                                        wrap: word-wrap;
                                        line-height-factor: 1.1;
                                        horizontal-stretch: 1;
                                    }
                                    Text {
                                        text: root.adblock_notice_text;
                                        color: root.adblock_notice_text == "" ? ItSpaceTheme.foreground.transparentize(0.42) : ItSpaceTheme.accent;
                                        font-size: 13px;
                                        wrap: word-wrap;
                                        line-height-factor: 1.1;
                                        horizontal-stretch: 1;
                                    }
                                    Text {
                                        text: root.adblock_error_text;
                                        color: root.adblock_error_text == "" ? ItSpaceTheme.foreground.transparentize(0.4) : #f2555a;
                                        font-size: 13px;
                                        wrap: word-wrap;
                                        line-height-factor: 1.1;
                                        horizontal-stretch: 1;
                                    }
                                }
                            }

                            Panel {
                                VerticalLayout {
                                    alignment: start;
                                    padding-left: 11px;
                                    padding-right: 14px;
                                    padding-top: 11px;
                                    padding-bottom: 11px;
                                    spacing: 7px;
                                    Text { text: "Community adblock lists"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    SettingsParagraph {
                                        text: "Curated community presets. These are opt-in downloads; only StevenBlack and Phishing.Database are bundled/enabled by default. Only domain rules affect DNS in this phase; cosmetic and scriptlet rules are counted as unsupported.";
                                        color: ItSpaceTheme.foreground.transparentize(0.26);
                                    }
                                    SettingsParagraph {
                                        text: "You are responsible for reviewing each source's terms before adding it — rows marked 'upstream terms' are not permissively licensed. Downloads contain indicator lists only; no connection data is uploaded.";
                                        color: ItSpaceTheme.foreground.transparentize(0.26);
                                    }
                                    Rectangle {
                                        height: 28px;
                                        background: ItSpaceTheme.surface;
                                        border-radius: 6px;
                                        HorizontalLayout {
                                            padding-left: 10px; padding-right: 10px; spacing: 8px;
                                            HeaderText { text: "List"; width: 210px; }
                                            HeaderText { text: "Category"; width: 118px; }
                                            HeaderText { text: "License"; width: 164px; }
                                            HeaderText { text: "Description"; horizontal-stretch: 1; }
                                            HeaderText { text: ""; width: 82px; }
                                        }
                                    }
                                    ListView {
                                        height: 216px;
                                        for row in root.suggested_adblock_rows: Rectangle {
                                            height: row.is-header ? 32px : 36px;
                                            if row.is-header: Rectangle {
                                                x: 0px;
                                                y: 0px;
                                                width: parent.width;
                                                height: 30px;
                                                border-radius: 5px;
                                                background: group_touch.has-hover ? ItSpaceTheme.accent.transparentize(0.9) : ItSpaceTheme.accent.transparentize(0.94);
                                                group_touch := TouchArea {
                                                    mouse-cursor: pointer;
                                                    clicked => { root.adblock_suggested_group_toggled(row.category); }
                                                }
                                                Text {
                                                    x: 9px;
                                                    width: 22px;
                                                    height: parent.height;
                                                    text: row.collapsed ? "▸" : "▾";
                                                    color: ItSpaceTheme.accent;
                                                    font-size: 14px;
                                                    font-weight: 800;
                                                    vertical-alignment: center;
                                                }
                                                Text {
                                                    x: 29px;
                                                    width: 220px;
                                                    height: parent.height;
                                                    text: row.category;
                                                    color: ItSpaceTheme.accent;
                                                    font-size: 14px;
                                                    font-weight: 800;
                                                    vertical-alignment: center;
                                                }
                                                Text {
                                                    x: parent.width - 82px;
                                                    width: 70px;
                                                    height: parent.height;
                                                    text: row.description;
                                                    color: ItSpaceTheme.foreground.transparentize(0.42);
                                                    font-size: 14px;
                                                    horizontal-alignment: right;
                                                    vertical-alignment: center;
                                                }
                                            }
                                            if !row.is-header: HorizontalLayout {
                                                y: 0px;
                                                height: 36px;
                                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                                RowText { text: row.name; width: 210px; font-size: 14px; }
                                                RowText { text: row.category; width: 118px; font-size: 14px; color: ItSpaceTheme.foreground.transparentize(0.2); }
                                                RowText { text: row.license; width: 164px; font-size: 14px; color: row.license == "upstream terms" ? ItSpaceTheme.warning-text : ItSpaceTheme.foreground.transparentize(0.18); }
                                                RowText { text: row.description; horizontal-stretch: 1; font-size: 14px; color: ItSpaceTheme.foreground.transparentize(0.28); }
                                                Rectangle {
                                                    width: 82px;
                                                    if !row.installed && !row.pending: AppButton {
                                                        compact: true;
                                                        y: 2px;
                                                        text: "Add";
                                                        clicked => { root.adblock_add_suggested(row.feed-index); }
                                                    }
                                                    if row.pending: Text {
                                                        width: parent.width;
                                                        height: 26px;
                                                        y: 2px;
                                                        text: "Adding…";
                                                        color: ItSpaceTheme.accent;
                                                        font-size: 14px;
                                                        font-weight: 700;
                                                        horizontal-alignment: center;
                                                        vertical-alignment: center;
                                                    }
                                                    if row.installed: Text {
                                                        width: parent.width;
                                                        height: 26px;
                                                        y: 2px;
                                                        text: "Installed";
                                                        color: ItSpaceTheme.foreground.transparentize(0.45);
                                                        font-size: 14px;
                                                        horizontal-alignment: center;
                                                        vertical-alignment: center;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            Panel {
                                VerticalLayout {
                                    alignment: start;
                                    padding-left: 11px;
                                    padding-right: 14px;
                                    padding-top: 11px;
                                    padding-bottom: 11px;
                                    spacing: 7px;
                                    Text { text: "Resolver options"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 9px;
                                        Text { text: "Updates"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 94px;
                                            model: ["Manual", "Daily", "Weekly"];
                                            current-index <=> root.adblock_update_index;
                                            selected(_) => { root.adblock_update_selected(self.current-index); }
                                        }
                                        Text { text: "Blocked answer"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 118px;
                                            model: ["0.0.0.0 / ::", "NXDOMAIN"];
                                            current-index <=> root.adblock_block_answer_index;
                                            selected(_) => { root.adblock_block_answer_selected(self.current-index); }
                                        }
                                        Text { text: "Query log"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 118px;
                                            model: ["Full", "Blocked only", "Off"];
                                            current-index <=> root.adblock_query_log_index;
                                            selected(_) => { root.adblock_query_log_selected(self.current-index); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Encrypted DNS"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 142px;
                                            model: ["Off", "Cloudflare DoT", "Cloudflare DoH", "Quad9 DoT", "Quad9 DoH", "Custom DoT", "Custom DoH"];
                                            current-index <=> root.adblock_encrypted_dns_index;
                                            selected(_) => { root.adblock_encrypted_dns_selected(self.current-index); }
                                        }
                                        ToolbarSwitch {
                                            text: "Plain fallback";
                                            checked: root.adblock_encrypted_fallback;
                                            toggled(value) => { root.adblock_encrypted_fallback_toggled(value); }
                                        }
                                        ToolbarButton { text: "Test"; clicked => { root.adblock_encrypted_test(); } }
                                        ToolbarButton { text: "Network DNS 5 min"; clicked => { root.adblock_captive_portal(); } }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Custom"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            text <=> root.adblock_encrypted_custom_text;
                                            placeholder-text: "name | TLS host | IP:port | /dns-query; backup | TLS host | IP:port | /dns-query";
                                        }
                                        ToolbarButton { text: "Apply encrypted"; clicked => { root.adblock_encrypted_apply_custom(); } }
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Exceptions"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            text <=> root.adblock_encrypted_exceptions_text;
                                            placeholder-text: "local, lan, home.arpa, corp.example";
                                        }
                                        Text { text: "Failover ms"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            width: 66px;
                                            text <=> root.adblock_encrypted_timeout_text;
                                        }
                                    }
                                    Text {
                                        text: root.adblock_encrypted_status_text;
                                        color: root.adblock_encrypted_status_text == "Encrypted DNS off" ? ItSpaceTheme.foreground.transparentize(0.38) : ItSpaceTheme.accent;
                                        font-size: 13px;
                                        wrap: word-wrap;
                                        line-height-factor: 1.1;
                                        horizontal-stretch: 1;
                                    }
                                    Text {
                                        text: root.adblock_encrypted_test_result_text;
                                        color: ItSpaceTheme.info;
                                        font-size: 13px;
                                        wrap: word-wrap;
                                        line-height-factor: 1.1;
                                        horizontal-stretch: 1;
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        ToolbarSwitch {
                                            text: "DNS bypass protection";
                                            checked: root.dns_bypass_enabled;
                                            toggled(value) => { root.dns_bypass_enabled = value; root.dns_bypass_toggled(value); }
                                        }
                                        ToolbarSwitch {
                                            text: "Block public DoH";
                                            checked: root.dns_bypass_block_doh;
                                            toggled(value) => { root.dns_bypass_block_doh = value; root.dns_bypass_block_doh_toggled(value); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Bypass exceptions"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        LineEdit {
                                            horizontal-stretch: 1;
                                            text <=> root.dns_bypass_exceptions_text;
                                            placeholder-text: "destination IP/CIDR allowed on ports 53/853, comma separated";
                                            edited(text) => { root.dns_bypass_exceptions_changed(text); }
                                        }
                                    }
                                    Text {
                                        text: root.dns_bypass_status;
                                        color: ItSpaceTheme.accent;
                                        font-size: 13px;
                                        wrap: word-wrap;
                                        line-height-factor: 1.1;
                                        horizontal-stretch: 1;
                                    }
                                    VerticalLayout {
                                        alignment: start;
                                        spacing: 5px;
                                        horizontal-stretch: 1;
                                        SettingsParagraph {
                                            text: "The selected encrypted-DNS provider can see lookups.";
                                            color: ItSpaceTheme.foreground.transparentize(0.28);
                                        }
                                        SettingsParagraph {
                                            text: "Certificates are verified, DoH uses HTTP/2, and plaintext fallback is off unless explicitly enabled. The optional DNS-bypass protection above is a Linux firewall rule set that refuses external DNS while this resolver owns system DNS.";
                                            color: ItSpaceTheme.foreground.transparentize(0.28);
                                        }
                                        SettingsParagraph {
                                            text: "Query logs remain local.";
                                            color: ItSpaceTheme.foreground.transparentize(0.28);
                                        }
                                    }
                                }
                            }

                            Panel {
                                VerticalLayout {
                                    alignment: start;
                                    padding-left: 11px;
                                    padding-right: 14px;
                                    padding-top: 11px;
                                    padding-bottom: 11px;
                                    spacing: 7px;
                                    Text { text: "Installed subscriptions"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Rectangle {
                                        height: 30px;
                                        background: ItSpaceTheme.surface;
                                        border-radius: 6px;
                                        HorizontalLayout {
                                            padding-left: 10px; padding-right: 10px; spacing: 8px;
                                            HeaderText { text: "List"; width: 200px; }
                                            HeaderText { text: "URL"; horizontal-stretch: 1; }
                                            HeaderText { text: "Category"; width: 110px; }
                                            HeaderText { text: "License"; width: 88px; }
                                            HeaderText { text: "Rules"; width: 80px; }
                                            HeaderText { text: "Skipped"; width: 70px; }
                                            HeaderText { text: "Updated"; width: 140px; }
                                            HeaderText { text: "Enabled"; width: 76px; }
                                            HeaderText { text: "Actions"; width: 132px; }
                                        }
                                    }
                                    ListView {
                                        height: 152px;
                                        for row in root.adblock_list_rows: Rectangle {
                                            height: 34px;
                                            border-radius: 4px;
                                            border-width: row.assistant_highlighted ? 1.5px : 0px;
                                            border-color: ItSpaceTheme.warning-text;
                                            background: row.assistant_highlighted ? ItSpaceTheme.warning.transparentize(0.88) : transparent;
                                            HorizontalLayout {
                                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                                RowText { text: row.name; width: 200px; font-size: 14px; }
                                                SelectableText { text: row.url; horizontal-stretch: 1; font-size: 14px; color: ItSpaceTheme.foreground.transparentize(0.3); single-line: true; wrap: no-wrap; vertical-alignment: center; }
                                                RowText { text: row.category; width: 110px; font-size: 14px; }
                                                RowText { text: row.license; width: 88px; font-size: 14px; }
                                                RowText { text: row.rules; width: 80px; font-size: 14px; horizontal-alignment: right; }
                                                RowText { text: row.unsupported; width: 70px; font-size: 14px; horizontal-alignment: right; color: row.unsupported == "0" ? ItSpaceTheme.foreground.transparentize(0.25) : ItSpaceTheme.warning-text; }
                                                RowText { text: row.updated; width: 140px; font-size: 14px; color: ItSpaceTheme.foreground.transparentize(0.28); }
                                                Rectangle {
                                                    width: 76px;
                                                    ToolbarSwitch {
                                                        height: 28px;
                                                        y: 3px;
                                                        text: row.enabled ? "On" : "Off";
                                                        checked: row.enabled;
                                                        toggled(value) => { root.adblock_list_toggled(row.list-id, value); }
                                                    }
                                                }
                                                Rectangle {
                                                    width: 132px;
                                                    HorizontalLayout {
                                                        y: 3px;
                                                        spacing: 5px;
                                                        AppButton { text: "Update"; compact: true; clicked => { root.adblock_update_list(row.list-id); } }
                                                        AppButton { text: "Remove"; compact: true; clicked => { root.adblock_remove_list(row.list-id); } }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if root.adblock_list_rows.length == 0: Text {
                                        height: 34px;
                                        text: "No daemon adblock subscriptions installed yet.";
                                        color: ItSpaceTheme.foreground.transparentize(0.38);
                                        font-size: 13px;
                                        horizontal-alignment: center;
                                        vertical-alignment: center;
                                    }
                                }
                            }

                            HorizontalLayout {
                                height: 250px;
                                spacing: 9px;
                                Panel {
                                    horizontal-stretch: 1;
                                    VerticalLayout {
                                        padding: 10px;
                                        spacing: 6px;
                                        Text { text: "My allowlist"; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 700; }
                                        TextEdit {
                                            vertical-stretch: 1;
                                            text <=> root.adblock_allow_text;
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            ToolbarButton { text: "Save"; clicked => { root.adblock_save_personal(true); } }
                                            ToolbarButton { text: "Import"; clicked => { root.adblock_import_personal(true); } }
                                            ToolbarButton { text: "Export"; clicked => { root.adblock_export_personal(true); } }
                                            Rectangle { horizontal-stretch: 1; }
                                        }
                                    }
                                }
                                Panel {
                                    horizontal-stretch: 1;
                                    VerticalLayout {
                                        padding: 10px;
                                        spacing: 6px;
                                        Text { text: "My blocklist"; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 700; }
                                        TextEdit {
                                            vertical-stretch: 1;
                                            text <=> root.adblock_block_text;
                                        }
                                        HorizontalLayout {
                                            spacing: 8px;
                                            ToolbarButton { text: "Save"; clicked => { root.adblock_save_personal(false); } }
                                            ToolbarButton { text: "Import"; clicked => { root.adblock_import_personal(false); } }
                                            ToolbarButton { text: "Export"; clicked => { root.adblock_export_personal(false); } }
                                            Rectangle { horizontal-stretch: 1; }
                                        }
                                    }
                                }
                            }

                            Text {
                                height: 40px;
                                text: "One domain per line. Hosts-file lines, *.domain, ||domain^ and @@||domain^ exceptions are supported. Personal allow entries override personal blocks and subscriptions; built-in safety entries protect local names.";
                                color: ItSpaceTheme.foreground.transparentize(0.34);
                                font-size: 14px;
                                wrap: word-wrap;
                            }
                        }

                        if root.settings_category_safe == 4: VerticalLayout {
                            spacing: 9px;
                            HorizontalLayout {
                                height: 94px;
                                spacing: 8px;
                                SettingsMetric {
                                    title: "Traffic samples";
                                    value: root.history_sample_count;
                                    explanation: "System-wide rates retained for chart history.";
                                }
                                SettingsMetric {
                                    title: "Connection records";
                                    value: root.history_connection_count;
                                    explanation: "Socket lifetimes retained for time filtering.";
                                }
                                SettingsMetric {
                                    title: "Database size";
                                    value: root.history_size_text;
                                    explanation: "Local SQLite storage, settings, events, and caches.";
                                }
                                SettingsMetric {
                                    title: "Long-term hours";
                                    value: root.history_hourly_count;
                                    explanation: "Hourly traffic retained for about 400 days.";
                                }
                                SettingsMetric {
                                    title: "Icon coverage";
                                    value: root.icon_coverage_value;
                                    explanation: root.icon_coverage_text;
                                }
                            }

                            Panel {
                                height: 174px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Application icons"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        NotificationSwitch {
                                            text: "Prefer built-in icons";
                                            checked: root.prefer_builtin_icons;
                                            toggled(value) => { root.prefer_builtin_icons = value; root.prefer_builtin_icons_changed(value); }
                                        }
                                        NotificationSwitch {
                                            text: "Show brand logos";
                                            checked: root.show_brand_logos;
                                            toggled(value) => { root.show_brand_logos = value; root.show_brand_logos_changed(value); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: "Default order: installed application icon, bundled catalog brand mark, category or process glyph, then letter tile. Prefer built-in icons tries bundled icons first for a uniform look but still uses an installed icon when no bundled match exists. Show brand logos off uses glyphs only. Changes clear the decoded-icon cache and refresh rows immediately; both settings are stored locally. Logos are trademarks of their owners and are shown only to identify the software being run.";
                                        color: ItSpaceTheme.foreground.transparentize(0.24);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 190px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "History retention"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Text {
                                        text: "History is sampled about every five seconds to remain lightweight. Older rows are pruned automatically. Exact per-process byte volumes require capture mode; unprivileged monitoring records socket lifetimes and system-wide rates.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    SelectableText {
                                        text: root.longterm_stats_text;
                                        color: ItSpaceTheme.accent;
                                        font-size: 14px;
                                        height: 34px;
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Keep history"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 130px;
                                            model: ["2 hours", "24 hours", "7 days", "30 days"];
                                            current-index <=> root.history_index;
                                            selected(_) => { root.history_selected(self.current-index); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                }
                            }

                            Panel {
                                height: 282px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Import, export, catalog, and cleanup"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Text {
                                        text: "JSON export/import preserves history. User-catalog JSON contains only your notes, overrides, custom descriptions, and local cached text. Imported offline catalogs are checked for schema version and content integrity before use.";
                                        color: ItSpaceTheme.foreground.transparentize(0.18);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text {
                                            text: root.catalog_coverage_text;
                                            color: ItSpaceTheme.foreground;
                                            font-size: 13px;
                                            horizontal-stretch: 1;
                                            vertical-alignment: center;
                                        }
                                        AppButton { text: "Export list…"; clicked => { root.export_catalog_report(); } }
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        AppButton { text: "Export history"; clicked => { root.export_history(); } }
                                        AppButton { text: "Import history"; clicked => { root.import_history(); } }
                                        AppButton { text: "Export CSV report"; clicked => { root.export_csv_report(); } }
                                        AppButton { text: "Clear history"; clicked => { root.clear_history(); } }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        AppButton { text: "Export user catalog"; clicked => { root.export_user_catalog(); } }
                                        AppButton { text: "Import user catalog"; clicked => { root.import_user_catalog(); } }
                                        AppButton { text: "Import offline catalog"; clicked => { root.import_catalog_file(); } }
                                        AppButton { text: "Sources & licences"; clicked => { root.catalog_sources_requested(); } }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                }
                            }
                        }

                        if root.settings_category_safe == 5: VerticalLayout {
                            alignment: start;
                            spacing: 9px;
                            Panel {
                                VerticalLayout {
                                    alignment: start;
                                    padding-left: 11px;
                                    padding-right: 14px;
                                    padding-top: 11px;
                                    padding-bottom: 11px;
                                    spacing: 7px;
                                    Text { text: "Local learning"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    NotificationSwitch {
                                        text: "Learn local application behavior on this computer";
                                        checked: root.scorecard_learn;
                                        toggled(value) => { root.scorecard_learn = value; root.scorecard_learn_changed(value); }
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Keep learned behavior"; color: ItSpaceTheme.foreground; font-size: 14px; vertical-alignment: center; }
                                        AppComboBox {
                                            width: 105px;
                                            model: ["30 days", "90 days", "180 days"];
                                            current-index <=> root.scorecard_days_index;
                                            selected(_) => { root.scorecard_days_selected(self.current-index); }
                                        }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    VerticalLayout {
                                        alignment: start;
                                        spacing: 5px;
                                        horizontal-stretch: 1;
                                        SettingsParagraph {
                                            text: root.scorecard_learning_disclosure;
                                        }
                                        SettingsParagraph {
                                            text: "Learning is off by default. When enough local history exists, baseline factors and unusualness also score destinations; until then those checks are explicitly listed as unavailable.";
                                        }
                                    }
                                }
                            }
                            Panel {
                                VerticalLayout {
                                    alignment: start;
                                    padding-left: 11px;
                                    padding-right: 14px;
                                    padding-top: 11px;
                                    padding-bottom: 11px;
                                    spacing: 8px;
                                    Text { text: "Learned data and suggestions"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        AppButton {
                                            text: root.scorecard_clear_confirm ? "Confirm clear" : "Clear learned data";
                                            destructive: true;
                                            clicked => { root.scorecard_clear_learned(); }
                                        }
                                        AppButton { text: "Reset suggestions"; clicked => { root.scorecard_reset_suggestions(); } }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    if root.scorecard_clear_confirm: SettingsParagraph {
                                        text: "Click Confirm clear again within a few seconds to erase learned scorecard rows, feedback decisions, scoped marks, and daily score history on this computer.";
                                        color: ItSpaceTheme.warning-text;
                                    }
                                    if !root.scorecard_clear_confirm: VerticalLayout {
                                        alignment: start;
                                        spacing: 5px;
                                        horizontal-stretch: 1;
                                        SettingsParagraph {
                                            text: "Clear learned data asks for confirmation and removes learned rows, feedback decisions, scoped marks, and daily score history.";
                                            color: ItSpaceTheme.foreground.transparentize(0.3);
                                        }
                                        SettingsParagraph {
                                            text: "Reset suggestions removes the local suggestion model, scoped marks, and daily score history; item decisions stay and can train the model again only if they change. Suggestions never change score or band; only explicit Looks fine/Suspicious decisions affect R02/R03.";
                                            color: ItSpaceTheme.foreground.transparentize(0.3);
                                        }
                                        SettingsParagraph {
                                            text: "Tray count and notification preferences take effect immediately; notifications are advice only and repeat for the same item at most once every 24 hours.";
                                            color: ItSpaceTheme.foreground.transparentize(0.3);
                                        }
                                    }
                                }
                            }
                            Panel {
                                VerticalLayout {
                                    alignment: start;
                                    padding-left: 11px;
                                    padding-right: 14px;
                                    padding-top: 11px;
                                    padding-bottom: 11px;
                                    spacing: 7px;
                                    Text { text: "Visibility"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    NotificationSwitch {
                                        text: "Show review count in tray surfaces when available";
                                        checked: root.scorecard_tray;
                                        toggled(value) => { root.scorecard_tray = value; root.scorecard_tray_changed(value); }
                                    }
                                    NotificationSwitch {
                                        text: "Notify when a row first needs review or worsens";
                                        checked: root.scorecard_notify;
                                        toggled(value) => { root.scorecard_notify = value; root.scorecard_notify_changed(value); }
                                    }
                                    Text {
                                        text: "The scorecard helps you decide. It does not block anything and can be wrong.";
                                        color: ItSpaceTheme.warning-text;
                                        font-size: 14px;
                                        font-weight: 650;
                                        wrap: word-wrap;
                                    }
                                }
                            }
                        }

                        if root.settings_category_safe == 8: VerticalLayout {
                            spacing: 9px;
                            Panel {
                                height: 320px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Space Net Monitor " + root.about_version; color: ItSpaceTheme.foreground; font-size: 16px; font-weight: 700; }
                                    Text {
                                        height: 38px;
                                        text: "Local-first network visibility and opt-in local enforcement. Monitoring data, catalogs, GeoIP lookups, scorecard evidence, and user decisions remain on this machine; no connection data is uploaded.";
                                        color: ItSpaceTheme.foreground.transparentize(0.22);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                    Text { text: "Feature list"; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 700; }
                                    Text {
                                        height: 188px;
                                        text: "• Live local TCP/UDP connection monitoring with process attribution, grouping, icons, filtering, charts, history, and export\n• Offline GeoIP/ASN enrichment, threat-indicator matching, and a validated offline application/service catalog\n• LAN device inventory, mDNS/OUI enrichment, consent-gated active discovery, and an interactive logical network graph\n• Optional packet capture with exact process byte attribution and passive DNS, TLS SNI, and plaintext HTTP metadata correlation\n• Advisory local Scorecard with explainable factors, opt-in learning, feedback suggestions, tray integration, and default-off notifications\n• Optional privileged daemon for adblock/personal DNS filtering, encrypted DNS upstreams, firewall rules, forwarding controls, and Linux TLS inspection\n• Catalog coverage reporting and display-only local application metadata for uncatalogued programs\n• Windows, macOS, Linux, and experimental FreeBSD packages with local-only storage and published checksums";
                                        color: ItSpaceTheme.foreground.transparentize(0.08);
                                        font-size: 14px;
                                        wrap: word-wrap;
                                    }
                                }
                            }
                            Panel {
                                height: 430px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Changelog"; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; }
                                    Rectangle {
                                        vertical-stretch: 1;
                                        border-radius: 6px;
                                        background: ItSpaceTheme.background;
                                        TextEdit {
                                            x: 8px;
                                            y: 6px;
                                            width: parent.width - 16px;
                                            height: parent.height - 12px;
                                            text: root.about_changelog;
                                            read-only: true;
                                            font-size: 14px;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    export component AppWindow inherits Window {
        title: "Space Net Monitor";
        icon: @image-url("../assets/app-icon/spacenetmon.png");
        preferred-width: 1180px;
        preferred-height: 720px;
        min-width: 1280px;
        min-height: 720px;
        background: ItSpaceTheme.background;
        forward-focus: key_scope;

        in-out property <string> filter_text: "";
        in-out property <bool> show_listening: false;
        in-out property <bool> paused: false;
        in-out property <bool> dark_theme: true;
        in-out property <int> refresh_index: 1;
        in-out property <int> group_index: 0;
        in-out property <int> sort_index: 0;
        in-out property <int> current_tab: 0;
        in-out property <int> settings_category: 0;
        in-out property <string> about_version: "";
        in-out property <string> about_changelog: "";
        in-out property <int> tray_backend_index: 0;
        in-out property <bool> tray_backend_visible: false;
        in-out property <image> chart_image;
        in-out property <string> chart_max_text: "0 B/s";
        in-out property <string> chart_mid_text: "0 B/s";
        in-out property <string> chart_time_left: "now";
        in-out property <string> chart_time_mid: "now";
        in-out property <string> chart_time_right: "now";
        in-out property <float> chart_select_start: 0;
        in-out property <float> chart_select_end: -1;
        in-out property <bool> zoom_active: false;
        in-out property <string> zoom_text: "";
        in-out property <string> stats_scope_text: "Current socket snapshot";
        in-out property <string> chart_totals_text: "";
        in-out property <string> chart_hover_text: "";
        in-out property <string> status_text: "Starting…";
        // Event-forwarding threads increment this counter only to wake the UI;
        // the counter value itself is not displayed or otherwise meaningful.
        in-out property <int> ui_wakeup_counter: 0;
        in-out property <string> bandwidth_text: "▼ 0 B/s   ▲ 0 B/s";
        in-out property <string> download_text: "▼ 0 B/s";
        in-out property <string> upload_text: "▲ 0 B/s";
        in-out property <string> details_title: "Details";
        in-out property <string> details_subtitle: "";
        in-out property <string> details_stat_left_label: "";
        in-out property <string> details_stat_left_value: "";
        in-out property <string> details_stat_right_label: "";
        in-out property <string> details_stat_right_value: "";
        in-out property <image> details_icon;
        in-out property <[DetailRow]> detail_rows: [];
        in-out property <bool> details_visible: false;
        in-out property <bool> assistant_review_visible: false;
        in-out property <string> assistant_badge_text: "";
        in-out property <[AssistantFindingRow]> assistant_rows: [];
        in-out property <[AssistantProtectionChecklistRow]> assistant_protection_rows: [];
        in-out property <string> assistant_protection_title_key: "";
        in-out property <string> assistant_protection_title: "";
        in-out property <string> assistant_last_review_text: "No review yet";
        in-out property <string> assistant_status_text: "";
        in-out property <string> assistant_empty_title_text: "No review yet";
        in-out property <string> assistant_empty_detail_text: "";
        in-out property <bool> assistant_rerun_enabled: true;
        in-out property <bool> assistant_show_more_visible: false;
        in-out property <string> assistant_show_more_text: "Show more";
        in-out property <bool> assistant_glossary_callout_visible: false;
        in-out property <string> assistant_glossary_callout_title: "";
        in-out property <string> assistant_glossary_callout_body: "";
        in-out property <bool> assistant_review_enabled: true;
        in-out property <bool> assistant_learn_enabled: true;
        in-out property <int> assistant_sensitivity_index: 1;
        in-out property <[bool]> assistant_group_enabled: [];
        in-out property <[AssistantMutedRow]> assistant_muted_rows: [];
        in-out property <bool> assistant_pending_mute_visible: false;
        in-out property <string> assistant_pending_mute_display: "";
        in-out property <string> assistant_pending_mute_detail: "";
        in-out property <int> assistant_settings_focus: 0;
        in-out property <string> assistant_settings_status_text: "";
        in-out property <string> assistant_data_status_text: "Assistant local data has not been measured yet";
        in-out property <bool> assistant_restore_dismissed_enabled: false;
        in-out property <bool> assistant_reset_confirm: false;
        in-out property <bool> assistant_clear_learned_confirm: false;
        in-out property <string> details_item_key: "";
        in-out property <string> details_kind: "";
        in-out property <string> details_platform: "";
        in-out property <string> details_identifiers: "";
        in-out property <string> details_note: "";
        in-out property <bool> details_has_match: false;
        in-out property <bool> details_has_overrides: false;
        in-out property <bool> details_edit_open: false;
        in-out property <string> details_edit_display_name: "";
        in-out property <string> details_edit_category: "";
        in-out property <string> details_edit_summary: "";
        in-out property <string> details_edit_description: "";
        in-out property <string> details_custom_display_name: "";
        in-out property <string> details_custom_summary: "";
        in-out property <string> details_custom_description: "";
        in-out property <string> details_context_kind: "";
        in-out property <bool> details_protection_visible: false;
        in-out property <string> details_protection_verdict: "";
        in-out property <bool> details_score_visible: false;
        in-out property <int> details_score_decision: -1;
        in-out property <bool> details_score_assistant_visible: false;
        in-out property <string> details_score_assistant_case_id: "";
        in-out property <string> details_assistant_open_label: "";
        in-out property <bool> details_score_mark_choice_open: false;
        in-out property <int> details_score_mark_scope_index: 0;
        in-out property <int> details_score_mark_expiry_index: 0;
        in-out property <bool> details_rule_choice_open: false;
        in-out property <string> details_rule_choice_action: "Allow";
        in-out property <int> details_rule_destination_scope_index: 0;
        in-out property <int> details_rule_port_scope_index: 0;
        in-out property <int> details_rule_duration_index: 0;
        in-out property <bool> details_show_domain_action: false;
        in-out property <[ConnRow]> conn_rows: [];
        in-out property <[AppRow]> app_rows: [];
        in-out property <[FavoriteRow]> favorite_rows: [];
        in-out property <[FavoriteConnRow]> favorite_conn_rows: [];
        in-out property <string> favorite_group_title: "No favorite selected";
        in-out property <string> favorite_group_subtitle: "Add favorites from connection or app context menus.";
        in-out property <[EventRow]> event_rows: [];
        in-out property <[SimpleRow]> top_app_rows: [];
        in-out property <[SimpleRow]> top_host_rows: [];
        in-out property <[SimpleRow]> top_service_rows: [];
        in-out property <[BlacklistRow]> blacklist_rows: [];
        in-out property <[SecurityMatchRow]> security_match_rows: [];
        in-out property <[SecurityFeedRow]> security_feed_rows: [];
        in-out property <[SecurityHistoryRow]> security_history_rows: [];
        in-out property <[AdblockQueryRow]> adblock_query_rows: [];
        in-out property <[AdblockListRow]> adblock_list_rows: [];
        in-out property <[SuggestedAdblockRow]> suggested_adblock_rows: [];
        in-out property <bool> adblock_enabled: false;
        in-out property <bool> adblock_running: false;
        in-out property <bool> adblock_paused: false;
        in-out property <bool> adblock_daemon_available: false;
        in-out property <bool> daemon_service_install_state_known: false;
        in-out property <bool> daemon_service_installed: false;
        in-out property <bool> adblock_install_open: false;
        in-out property <bool> adblock_installing: false;
        in-out property <bool> adblock_uninstall_open: false;
        in-out property <bool> adblock_uninstalling: false;
        in-out property <ProtectionServiceText> protection_service_text;
        in-out property <string> protection_service_state_hint_text: "";
        in-out property <int> adblock_pause_index: 0;
        in-out property <string> adblock_status_text: "Daemon not connected";
        in-out property <string> adblock_queries_text: "0";
        in-out property <string> adblock_blocked_text: "0";
        in-out property <string> adblock_percent_text: "0%";
        in-out property <string> adblock_rules_text: "0 rules";
        in-out property <string> adblock_active_domains_text: "0";
        in-out property <string> adblock_top_blocked_text: "none";
        in-out property <string> adblock_last_update_text: "never";
        in-out property <string> adblock_listen_text: "127.0.0.1:53";
        in-out property <string> adblock_error_text: "";
        in-out property <string> adblock_notice_text: "";
        in-out property <string> adblock_test_text: "";
        in-out property <string> adblock_test_result: "";
        in-out property <string> adblock_query_filter: "";
        in-out property <string> adblock_selected_domain: "";
        in-out property <string> adblock_allow_text: "";
        in-out property <string> adblock_block_text: "";
        in-out property <string> adblock_url_text: "";
        in-out property <int> adblock_update_index: 1;
        in-out property <int> adblock_block_answer_index: 0;
        in-out property <int> adblock_query_log_index: 1;
        in-out property <int> adblock_encrypted_dns_index: 0;
        in-out property <string> adblock_encrypted_custom_text: "";
        in-out property <string> adblock_encrypted_exceptions_text: "";
        in-out property <string> adblock_encrypted_timeout_text: "1800";
        in-out property <bool> adblock_encrypted_fallback: false;
        in-out property <string> adblock_encrypted_status_text: "Encrypted DNS off";
        in-out property <string> adblock_encrypted_test_result_text: "Manual encrypted-DNS test not run yet.";
        in-out property <string> firewall_status_text: "Daemon not connected";
        in-out property <string> firewall_backend_text: "unknown";
        in-out property <int> firewall_section: 0;
        in-out property <bool> firewall_disable_all_confirm: false;
        in-out property <string> firewall_error_text: "";
        in-out property <bool> firewall_enabled: false;
        in-out property <bool> firewall_active: false;
        in-out property <bool> firewall_prompt_fail_open: true;
        in-out property <int> firewall_prompt_timeout_index: 1;
        in-out property <int> firewall_prompt_overflow_count: 0;
        in-out property <int> firewall_input_policy_index: 0;
        in-out property <int> firewall_mode_index: 0;
        in-out property <bool> firewall_ask_wizard_open: false;
        in-out property <[FirewallAskOfferRow]> firewall_ask_offer_rows: [];
        in-out property <bool> firewall_pending_confirmation: false;
        in-out property <string> firewall_pending_text: "";
        in-out property <[FirewallServiceRow]> firewall_service_rows: [];
        in-out property <[FirewallListenRow]> firewall_listen_rows: [];
        in-out property <[FirewallRuleRow]> firewall_rule_rows: [];
        in-out property <[FirewallRuleGroupRow]> firewall_rule_group_rows: [];
        in-out property <[FirewallBlockedRow]> firewall_blocked_rows: [];
        in-out property <bool> firewall_forwarding_detected: false;
        in-out property <bool> firewall_forwarding_enabled: false;
        in-out property <int> firewall_forwarding_policy_index: 0;
        in-out property <[FirewallForwardingZoneRow]> firewall_forwarding_zone_rows: [];
        in-out property <[FirewallForwardingZoneCounterRow]> firewall_forwarding_zone_counter_rows: [];
        in-out property <[FirewallForwardedDeviceRow]> firewall_forwarded_device_rows: [];
        in-out property <[FirewallDeviceRuleRow]> firewall_device_rule_rows: [];
        in-out property <[FirewallExternalFirewallRow]> firewall_external_firewall_rows: [];
        in-out property <string> firewall_device_rule_edit_id: "";
        in-out property <string> firewall_device_rule_device_ref: "";
        in-out property <string> firewall_device_rule_label: "";
        in-out property <string> firewall_device_rule_identity: "No device selected";
        in-out property <string> firewall_device_rule_mac: "";
        in-out property <string> firewall_device_rule_ips: "";
        in-out property <int> firewall_device_rule_match_index: 0;
        in-out property <int> firewall_device_rule_direction_index: 0;
        in-out property <int> firewall_device_rule_action_index: 1;
        in-out property <[string]> firewall_device_rule_action_model: ["Allow", "Drop", "Reject"];
        in-out property <string> firewall_device_rule_scope: "";
        in-out property <int> firewall_device_rule_protocol_index: 0;
        in-out property <string> firewall_device_rule_ports: "";
        in-out property <string> firewall_device_rule_interface: "";
        in-out property <string> firewall_device_rule_zone: "";
        in-out property <[string]> firewall_device_rule_zone_model: ["No zone — use exact interface/any"];
        in-out property <int> firewall_device_rule_zone_index: 0;
        in-out property <string> firewall_device_rule_group: "Devices";
        in-out property <int> firewall_device_rule_expiry_index: 0;
        in-out property <string> firewall_device_rule_note: "";
        in-out property <bool> firewall_device_rule_enabled: true;
        in-out property <string> firewall_device_rule_preview: "";
        in-out property <bool> firewall_device_rule_mac_supported: true;
        in-out property <bool> firewall_device_rule_protocol_supported: true;
        in-out property <bool> firewall_device_rule_reject_supported: true;
        in-out property <string> firewall_forwarding_traffic_detail: "";
        in-out property <string> firewall_forwarding_zone_edit_id: "";
        in-out property <string> firewall_forwarding_zone_name: "";
        in-out property <string> firewall_forwarding_zone_interfaces: "";
        in-out property <string> firewall_forwarding_zone_note: "";
        in-out property <bool> firewall_forwarding_zone_enabled: true;
        in-out property <bool> firewall_lan_dns_enabled: false;
        in-out property <string> firewall_lan_dns_interface: "";
        in-out property <string> firewall_lan_dns_listen_address: "";
        in-out property <string> firewall_lan_dns_allowed_subnets: "";
        in-out property <string> firewall_lan_dns_status_text: "LAN DNS is off";
        in-out property <bool> firewall_lan_dns_dirty: false;
        in-out property <string> firewall_group_delete_confirm: "";
        in-out property <string> firewall_group_name_text: "";
        in-out property <string> firewall_group_import_preview: "";
        in-out property <string> firewall_ruleset_text: "";
        in-out property <string> firewall_rule_edit_id: "";
        in-out property <int> firewall_rule_action_index: 1;
        in-out property <int> firewall_rule_direction_index: 0;
        in-out property <int> firewall_rule_protocol_index: 1;
        in-out property <string> firewall_rule_destination: "";
        in-out property <[string]> firewall_catalog_service_model: ["Manual destination"];
        in-out property <int> firewall_catalog_service_index: 0;
        in-out property <string> firewall_catalog_service_expansion: "";
        in-out property <string> firewall_rule_ports: "";
        in-out property <string> firewall_rule_program: "";
        in-out property <bool> firewall_rule_program_pinned: true;
        in-out property <FirewallRuleEditorAvailability> firewall_rule_editor_availability;
        in-out property <int> firewall_rule_user_index: 0;
        in-out property <string> firewall_rule_user_text: "";
        in-out property <string> firewall_rule_interface: "";
        in-out property <int> firewall_rule_interface_index: 0;
        in-out property <[string]> firewall_interface_model: ["Any"];
        in-out property <string> firewall_rule_group: "User rules";
        in-out property <string> firewall_rule_note: "";
        in-out property <bool> firewall_rule_priority_high: false;
        in-out property <int> firewall_rule_lifetime_index: 0;
        in-out property <string> firewall_rule_filter: "";
        in-out property <int> firewall_rule_sort_index: 0;
        in-out property <bool> firewall_risk_acknowledged: false;
        in-out property <string> firewall_custom_name: "";
        in-out property <string> firewall_custom_ports: "";
        in-out property <int> firewall_custom_protocol_index: 0;
        in-out property <int> firewall_custom_source_index: 0;
        in-out property <string> firewall_custom_cidr: "";
        in-out property <string> firewall_custom_interface: "";
        in-out property <bool> firewall_custom_anyone_confirmed: false;
        in-out property <bool> tls_available: true;
        in-out property <bool> tls_enabled: false;
        in-out property <bool> tls_consent: false;
        in-out property <bool> tls_fail_closed: false;
        in-out property <bool> tls_transparent_enabled: false;
        in-out property <bool> tls_quic_block: false;
        in-out property <string> tls_proxy_port_text: "18080";
        in-out property <string> tls_scope_text: "";
        in-out property <string> tls_app_scope_text: "";
        in-out property <string> tls_never_intercept_text: "";
        in-out property <string> tls_forwarded_devices_text: "";
        in-out property <bool> tls_lan_proxy_enabled: false;
        in-out property <bool> tls_lan_proxy_acknowledged: false;
        in-out property <string> tls_lan_proxy_port_text: "18081";
        in-out property <string> tls_lan_proxy_bindings_text: "";
        in-out property <string> tls_lan_proxy_sources_text: "";
        in-out property <bool> tls_lan_proxy_block_udp443: false;
        in-out property <string> tls_lan_proxy_candidates_text: "No private interface addresses detected";
        in-out property <[string]> tls_lan_binding_model: ["Select private interface/address…"];
        in-out property <string> tls_lan_proxy_endpoints_text: "No LAN proxy endpoints active";
        in-out property <string> tls_lan_proxy_status_text: "LAN explicit proxy off";
        in-out property <string> tls_status_text: "TLS inspection disabled";
        in-out property <string> tls_stats_text: "";
        in-out property <string> tls_recent_text: "";
        in-out property <string> tls_error_text: "";
        in-out property <[NetworkRow]> network_rows: [];
        in-out property <[SimpleRow]> lan_rows: [];
        in-out property <[NetworkRow]> lan_device_rows: [];
        in-out property <bool> lan_discovery_active: false;
        in-out property <bool> lan_discovery_consent_visible: false;
        in-out property <string> lan_discovery_status_text: "Active LAN discovery off";
        in-out property <string> lan_discovery_progress_text: "No active scan running";
        in-out property <[NetworkRow]> lan_discovery_interface_rows: [];
        in-out property <int> lan_discovery_interval_index: 0;
        in-out property <int> lan_discovery_retention_index: 1;
        in-out property <string> blacklist_url_text: "";
        in-out property <bool> threat_firewall_enabled: false;
        in-out property <string> threat_firewall_status: "Threat enforcement: off";
        in-out property <string> threat_forward_exceptions_text: "";
        in-out property <bool> dns_bypass_enabled: false;
        in-out property <bool> dns_bypass_block_doh: true;
        in-out property <string> dns_bypass_status: "DNS-bypass protection: off";
        in-out property <string> dns_bypass_exceptions_text: "";
        in-out property <string> security_indicator_count: "0";
        in-out property <string> security_match_count: "0";
        in-out property <string> security_source_count: "0";
        in-out property <bool> security_indicators_loading: false;
        in-out property <int> security_update_index: 2;
        in-out property <string> geo_country_status: "Not installed";
        in-out property <string> geo_asn_status: "Not installed";
        in-out property <string> geo_coverage: "0%";
        in-out property <int> history_index: 0;
        in-out property <string> history_sample_count: "0";
        in-out property <string> history_connection_count: "0";
        in-out property <string> history_size_text: "0 B";
        in-out property <string> icon_coverage_value: "0 platform · 0 bundled";
        in-out property <string> icon_coverage_text: "Icon coverage has not run yet";
        in-out property <bool> prefer_builtin_icons: false;
        in-out property <bool> show_brand_logos: true;
        in-out property <string> history_hourly_count: "0";
        in-out property <string> catalog_coverage_text: "0 of 0 apps seen have no catalog information";
        in-out property <string> longterm_stats_text: "";
        in-out property <image> map_image;
        in-out property <string> map_detail_text: "No public endpoints enriched yet";
        in-out property <string> home_location_text: "";
        in-out property <bool> notify_favorites: true;
        in-out property <bool> notify_malware: true;
        in-out property <bool> notify_blacklist: true;
        in-out property <bool> notify_adblock: true;
        in-out property <bool> notify_firewall: true;
        in-out property <bool> notify_dns: true;
        in-out property <bool> notify_protection: true;
        in-out property <bool> notify_ads_summary: false;
        in-out property <bool> notify_connection_timeouts: true;
        in-out property <bool> notify_program_changed: true;
        in-out property <bool> notify_firewall_rollback: true;
        in-out property <bool> notify_forwarded_device: false;
        in-out property <bool> notify_connection_waiting: true;
        in-out property <bool> notify_inbound_blocked: false;
        in-out property <bool> notify_list_update_failed: true;
        in-out property <bool> notify_adblock_pause: true;
        in-out property <bool> notify_hide_names: false;
        in-out property <bool> sound_alerts: false;
        in-out property <bool> capture_enabled: false;
        in-out property <string> selected_interface_text: "All interfaces";
        in-out property <string> capture_status_text: "Capture is starting…";
        in-out property <string> capture_stats_text: "";
        in-out property <string> process_aliases_text: "";
        in-out property <string> runtime_processes_text: "";
        in-out property <string> helper_processes_text: "";
        in-out property <bool> flow_collector_enabled: false;
        in-out property <string> flow_collector_port: "2055";
        in-out property <string> flow_status_text: "Flow collector disabled";
        in-out property <string> flow_stats_text: "";
        in-out property <string> flow_recent_text: "";
        in-out property <bool> interface_dropdown_open: false;
        in-out property <length> interface_dropdown_x: 0px;
        in-out property <length> interface_dropdown_y: 0px;
        in-out property <length> conn_col_connection: 250px;
        in-out property <length> conn_col_proto: 48px;
        in-out property <length> conn_col_local: 64px;
        in-out property <length> conn_col_ip: 125px;
        in-out property <length> conn_col_port: 56px;
        in-out property <length> conn_col_service: 104px;
        in-out property <length> conn_col_country: 52px;
        in-out property <length> conn_col_asn: 142px;
        in-out property <length> app_col_application: 240px;
        in-out property <length> app_col_connections: 100px;
        in-out property <length> app_col_destinations: 110px;
        in-out property <length> app_col_captured: 105px;
        in-out property <length> event_col_time: 145px;
        in-out property <length> event_col_type: 110px;
        in-out property <[ScoreRow]> scorecard_rows: [];
        in-out property <[ScoreMarkRow]> scorecard_mark_rows: [];
        in-out property <bool> scorecard_marks_open: false;
        in-out property <string> scorecard_high_count: "0";
        in-out property <string> scorecard_review_count: "0";
        in-out property <string> scorecard_low_count: "0";
        in-out property <string> scorecard_learning_status: "Learning is off: scores use rules only";
        in-out property <string> scorecard_status_text: "No scoring run yet";
        in-out property <string> scorecard_more_text: "";
        in-out property <int> scorecard_sort_index: 0;
        in-out property <int> scorecard_band_filter: 0;
        in-out property <int> scorecard_mode_index: 1;
        in-out property <bool> scorecard_needs_review_only: false;
        in-out property <bool> scorecard_new_this_week_only: false;
        in-out property <string> scorecard_newest_sort_label: "";
        in-out property <string> scorecard_new_this_week_label: "";
        in-out property <string> scorecard_new_tag_label: "";
        in-out property <length> scorecard_col_score: 68px;
        in-out property <length> scorecard_col_band: 98px;
        in-out property <length> scorecard_col_app: 165px;
        in-out property <length> scorecard_col_destination: 180px;
        in-out property <length> scorecard_col_reason: 260px;
        in-out property <length> scorecard_col_unusual: 62px;
        in-out property <length> scorecard_col_suggestion: 120px;
        in-out property <bool> scorecard_learn: false;
        in-out property <int> scorecard_days_index: 1;
        in-out property <string> scorecard_learning_disclosure: "";
        in-out property <bool> scorecard_tray: true;
        in-out property <bool> scorecard_notify: false;
        in-out property <bool> scorecard_clear_confirm: false;
        in-out property <[NetworkGraphNodeRow]> network_graph_nodes: [];
        in-out property <[NetworkGraphEdgeRow]> network_graph_edges: [];
        in-out property <[NetworkGraphListRow]> network_graph_list_rows: [];
        in-out property <string> network_graph_status_text: "Network graph is waiting for device inventory";
        in-out property <string> network_graph_counts_text: "0 devices";
        in-out property <string> network_graph_list_more_text: "";
        in-out property <int> network_graph_view_index: 0;
        in-out property <string> network_graph_search_text: "";
        in-out property <int> network_graph_type_filter_index: 0;
        in-out property <bool> network_graph_online_only: false;
        in-out property <bool> network_graph_findings_only: false;
        in-out property <bool> network_graph_new_only: false;
        in-out property <int> network_graph_cluster_filter_index: 0;
        in-out property <[string]> network_graph_cluster_filter_model: [];
        in-out property <int> network_graph_list_sort_column: 0;
        in-out property <bool> network_graph_list_sort_ascending: true;
        in-out property <bool> network_graph_overlay_enabled: true;
        in-out property <bool> network_graph_internet_expanded: false;
        in-out property <string> network_graph_hover_card_text: "";
        in-out property <string> network_graph_legend_new_text: "";
        in-out property <string> network_graph_legend_unmanaged_text: "";
        in-out property <string> network_graph_legend_dashed_text: "";
        in-out property <string> network_graph_legend_thickness_text: "";
        in-out property <float> network_graph_pan_x: 0;
        in-out property <float> network_graph_pan_y: 40;
        in-out property <float> network_graph_zoom: 1;
        in-out property <bool> network_device_edit_open: false;
        in-out property <string> network_device_edit_name: "";
        in-out property <int> network_device_edit_kind_index: 0;
        in-out property <bool> network_device_forwarding_available: false;
        in-out property <[FirewallDeviceRuleRow]> network_device_rule_rows: [];
        in-out property <bool> network_graph_notify: false;

        callback filter_changed(string);
        callback listening_toggled(bool);
        callback pause_toggled(bool);
        callback refresh_selected(int);
        callback group_selected(int);
        callback sort_selected(int);
        callback theme_changed(bool);
        callback chart_drag_start(float);
        callback chart_drag_update(float);
        callback chart_drag_end(float);
        callback chart_hover(float);
        callback chart_reset_zoom();
        callback map_clicked(float, float, float, float);
        callback chart_range_selected(int);
        in-out property <int> chart_range_index: 0;
        callback map_entry_clicked(int);
        callback country_row_activated(int);
        callback map_zoom(float);
        in-out property <bool> map_popover_visible: false;
        in-out property <float> map_popover_x: 0.5;
        in-out property <float> map_popover_y: 0.5;
        in-out property <string> map_popover_text: "";
        in-out property <[SimpleRow]> map_rows: [];
        in-out property <[CountryRow]> country_rows: [];
        in-out property <bool> threat_countries_only: false;
        in-out property <string> country_filter_text: "";
        callback country_filter_cleared();
        callback threat_countries_toggled(bool);
        callback hide_to_tray();
        callback quit_requested();
        callback conn_clicked(int);
        callback conn_action(int, string);
        callback app_clicked(int);
        callback app_action(int, string);
        callback overview_clicked(int, string);
        callback overview_action(int, string, string);
        callback favorite_clicked(int);
        callback favorite_delete(int);
        callback blacklist_delete(int);
        callback blacklist_toggle(int);
        callback threat_firewall_toggled(bool);
        callback threat_forward_exceptions_changed(string);
        callback dns_bypass_toggled(bool);
        callback dns_bypass_block_doh_toggled(bool);
        callback dns_bypass_exceptions_changed(string);
        callback security_match_clicked(int);
        callback import_blacklist_file();
        callback import_blacklist_url();
        callback download_geoip();
        callback import_geoip_file();
        callback close_details();
        callback detail_allow();
        callback detail_block();
        callback detail_block_domain();
        callback detail_create_rule();
        callback detail_show_rules();
        callback detail_score_fine();
        callback detail_score_suspicious();
        callback detail_score_watch();
        callback detail_score_undo();
        callback assistant_open_case(string);
        callback detail_score_mark_confirm();
        callback detail_score_mark_cancel();
        callback detail_rule_choice_confirm();
        callback detail_rule_choice_cancel();
        callback copy_detail_text(string);
        callback open_detail_link(string);
        callback save_detail_note();
        callback copy_detail_identifiers();
        callback save_detail_overrides();
        callback reset_detail_overrides();
        callback add_detail_description();
        callback toggle_detail_edit();
        callback refresh_ui();
        callback help_requested();
        callback load_recommended_security();
        callback security_update_selected(int);
        callback update_blacklists_now();
        callback adblock_refresh();
        callback adblock_install_confirmed();
        callback adblock_uninstall_confirmed();
        callback adblock_toggled(bool);
        callback adblock_test_requested();
        callback adblock_save_personal(bool);
        callback adblock_import_personal(bool);
        callback adblock_export_personal(bool);
        callback adblock_download_defaults();
        callback adblock_update_all();
        callback adblock_import_url();
        callback adblock_import_file();
        callback adblock_add_suggested(int);
        callback adblock_suggested_group_toggled(string);
        callback adblock_remove_list(int);
        callback adblock_update_list(int);
        callback adblock_list_toggled(int, bool);
        callback adblock_update_selected(int);
        callback adblock_block_answer_selected(int);
        callback adblock_query_log_selected(int);
        callback adblock_encrypted_dns_selected(int);
        callback adblock_encrypted_apply_custom();
        callback adblock_encrypted_fallback_toggled(bool);
        callback adblock_encrypted_test();
        callback adblock_captive_portal();
        callback adblock_pause_selected(int);
        callback adblock_query_filter_edited(string);
        callback adblock_query_details(int);
        callback adblock_copy_selected();
        callback adblock_add_selected_rule(bool);
        callback firewall_refresh();
        callback firewall_disable_all();
        callback firewall_enabled_toggled(bool);
        callback firewall_input_policy_selected(int);
        callback firewall_mode_selected(int);
        callback firewall_ask_wizard_confirmed();
        callback firewall_ask_wizard_cancelled();
        callback firewall_ask_offer_toggled(int);
        callback firewall_prompt_fail_open_toggled(bool);
        callback firewall_prompt_timeout_selected(int);
        callback firewall_service_toggled(string, bool);
        callback firewall_confirm_apply();
        callback firewall_revert_apply();
        callback firewall_add_custom_service();
        callback firewall_remove_service(string);
        callback firewall_listen_allow(string);
        callback firewall_copy_ruleset();
        callback firewall_save_rule();
        callback firewall_catalog_service_selected(int);
        callback firewall_browse_rule_program();
        callback firewall_edit_rule(string);
        callback firewall_duplicate_rule(string);
        callback firewall_clear_rule_form();
        callback firewall_rule_toggled(string, bool);
        callback firewall_remove_rule(string);
        callback firewall_group_set_enabled(string, bool);
        callback firewall_delete_group(string);
        callback firewall_create_group();
        callback firewall_rename_group(string);
        callback firewall_export_group(string);
        callback firewall_import_group();
        callback firewall_confirm_group_import();
        callback firewall_cancel_group_import();
        callback firewall_allow_blocked(string);
        callback firewall_forwarding_enabled_toggled(bool);
        callback firewall_forwarding_policy_selected(int);
        callback firewall_preview_device_rule();
        callback firewall_save_device_rule();
        callback firewall_clear_device_rule_form();
        callback firewall_edit_device_rule(string);
        callback firewall_device_rule_toggled(string, bool);
        callback firewall_remove_device_rule(string);
        callback firewall_move_device_rule(string, int);
        callback firewall_quarantine_device_rule();
        callback firewall_create_device_rule_from_address(string);
        callback firewall_make_device_rule_from_blocked(string);
        callback firewall_save_forwarding_zone();
        callback firewall_clear_forwarding_zone_form();
        callback firewall_edit_forwarding_zone(string);
        callback firewall_forwarding_zone_toggled(string, bool);
        callback firewall_remove_forwarding_zone(string);
        callback firewall_lan_dns_apply();
        callback tls_apply();
        callback tls_copy_lan_endpoints();
        callback tls_lan_binding_selected(int);
        callback tls_export_ca();
        callback tls_rotate_ca();
        callback catalog_sources_requested();
        callback export_user_catalog();
        callback import_user_catalog();
        callback import_catalog_file();
        callback history_selected(int);
        callback prefer_builtin_icons_changed(bool);
        callback show_brand_logos_changed(bool);
        callback export_history();
        callback import_history();
        callback clear_history();
        callback export_csv_report();
        callback export_catalog_report();
        callback home_location_changed(string);
        callback notify_favorites_changed(bool);
        callback notify_malware_changed(bool);
        callback notify_blacklist_changed(bool);
        callback notify_adblock_changed(bool);
        callback notify_firewall_changed(bool);
        callback notify_dns_changed(bool);
        callback notify_protection_changed(bool);
        callback notify_ads_summary_changed(bool);
        callback notify_connection_timeouts_changed(bool);
        callback notify_program_changed_changed(bool);
        callback notify_firewall_rollback_changed(bool);
        callback notify_forwarded_device_changed(bool);
        callback notify_connection_waiting_changed(bool);
        callback notify_inbound_blocked_changed(bool);
        callback notify_list_update_failed_changed(bool);
        callback notify_adblock_pause_changed(bool);
        callback notify_hide_names_changed(bool);
        callback sound_alerts_changed(bool);
        callback test_alert_sound();
        callback capture_enabled_changed(bool);
        callback process_aliases_changed(string);
        callback runtime_processes_changed(string);
        callback helper_processes_changed(string);
        callback flow_collector_toggled(bool);
        callback flow_collector_port_changed(string);
        callback lan_discovery_toggled(bool);
        callback lan_discovery_consent_accepted();
        callback lan_discovery_consent_cancelled();
        callback lan_discovery_interface_toggled(int, bool);
        callback lan_discovery_scan_now();
        callback lan_discovery_stop_scan();
        callback lan_discovery_interval_selected(int);
        callback lan_discovery_retention_selected(int);
        callback lan_discovery_export_devices();
        callback lan_discovery_clear_devices();
        callback interface_row_clicked(int);
        callback column_layout_changed();
        callback interface_select_all();
        callback interface_select_none();
        callback tray_backend_selected(int);
        callback tab_changed(int);
        callback scorecard_refresh_requested();
        callback scorecard_export_csv();
        callback scorecard_sort_selected(int);
        callback scorecard_band_selected(int);
        callback scorecard_mode_selected(int);
        callback scorecard_review_toggled(bool);
        callback scorecard_new_this_week_toggled(bool);
        callback scorecard_row_clicked(int);
        callback scorecard_row_action(int, string);
        callback scorecard_marks_toggled();
        callback scorecard_mark_removed(int);
        callback scorecard_learn_changed(bool);
        callback scorecard_days_selected(int);
        callback scorecard_clear_learned();
        callback scorecard_reset_suggestions();
        callback scorecard_tray_changed(bool);
        callback scorecard_notify_changed(bool);
        callback network_graph_node_clicked(string);
        callback network_graph_node_hover_changed(string, bool);
        callback network_graph_node_dragged(string, float, float);
        callback network_graph_node_drag_finished(string);
        callback network_graph_auto_layout();
        callback network_graph_fit(float, float);
        callback network_graph_overlay_toggled(bool);
        callback network_graph_internet_expansion_toggled();
        callback network_graph_view_changed(int);
        callback network_graph_search_edited(string);
        callback network_graph_type_filter_selected(int);
        callback network_graph_online_only_toggled(bool);
        callback network_graph_findings_only_toggled(bool);
        callback network_graph_new_only_toggled(bool);
        callback network_graph_cluster_filter_selected(int);
        callback network_graph_clear_filters();
        callback network_graph_list_sort_clicked(int);
        callback network_graph_list_row_clicked(string);
        callback network_graph_notify_changed(bool);
        callback network_device_save();
        callback network_device_copy_ip();
        callback network_device_copy_mac();
        callback network_device_show_connections();
        callback network_device_forwarding_rule();
        callback network_device_quarantine();
        callback network_device_rule_toggled(string, bool);
        callback network_device_rule_edit(string);
        callback network_device_rule_remove(string);
        callback network_device_forget();
        callback assistant_toggle();
        callback assistant_close();
        callback assistant_rerun();
        callback assistant_show_more();
        callback assistant_row_toggled(int);
        callback assistant_adjust_requested(int, int);
        callback assistant_suggestion_requested(int, int);
        callback assistant_dismiss_requested(int, int);
        callback assistant_feedback_requested(int, int);
        callback assistant_help_requested();
        callback assistant_glossary_link_activated(int, string);
        callback assistant_glossary_row_requested(int);
        callback assistant_protection_open(string);
        callback assistant_review_changed(bool);
        callback assistant_learn_changed(bool);
        callback assistant_sensitivity_selected(int);
        callback assistant_group_toggled(int, bool);
        callback assistant_unmute_requested(string);
        callback assistant_confirm_pending_mute();
        callback assistant_cancel_pending_mute();
        callback assistant_clear_learned();
        callback assistant_restore_dismissed();
        callback assistant_reset_data();
        callback settings_category_changed(int);
        callback ui_wakeup();

        changed ui_wakeup_counter => {
            root.ui_wakeup();
        }

        changed current_tab => {
            root.tab_changed(root.current_tab);
        }

        changed settings_category => {
            root.settings_category_changed(root.settings_category);
        }

        public function apply_theme() {
            Palette.color-scheme = root.dark_theme ? ColorScheme.dark : ColorScheme.light;
        }

        public function focus_assistant_sensitivity_control() {
            root.assistant_settings_focus = 1;
        }

        public function focus_assistant_group_controls() {
            root.assistant_settings_focus = 2;
        }

        key_scope := FocusScope {
            capture-key-pressed(event) => {
                if event.text == Key.Escape && root.assistant_review_visible {
                    root.assistant_close();
                    accept
                } else if event.text == Key.Escape && root.details_visible {
                    root.close_details();
                    accept
                } else {
                    reject
                }
            }

        VerticalLayout {
            padding: 10px;
            spacing: 8px;

            ScrollView {
                height: 34px;
                horizontal-stretch: 1;
                content-width: max(1200px, root.width - 20px);
            HorizontalLayout {
                width: max(1200px, root.width - 20px);
                height: 34px;
                spacing: 7px;
                Rectangle {
                    width: 24px;
                    background: transparent;
                    Rectangle {
                        width: 12px;
                        height: 12px;
                        x: 3px;
                        y: (parent.height - self.height) / 2;
                        border-radius: 6px;
                        background: ItSpaceTheme.download;
                    }
                }
                Text {
                    text: "Space Net Monitor";
                    color: ItSpaceTheme.foreground;
                    font-size: 16px;
                    font-weight: 700;
                    vertical-alignment: center;
                }
                Rectangle { width: 5px; }
                LineEdit {
                    width: 238px;
                    height: 32px;
                    placeholder-text: "Filter or app:name host:domain port:443…";
                    text <=> root.filter_text;
                    edited(text) => { root.filter_changed(text); }
                }
                if root.country_filter_text != "": Rectangle {
                    width: chip_layout.preferred-width + 18px;
                    height: 32px;
                    border-radius: 14px;
                    background: ItSpaceTheme.accent.transparentize(0.82);
                    border-width: 1px;
                    border-color: ItSpaceTheme.accent.transparentize(0.4);
                    chip_layout := HorizontalLayout {
                        padding-left: 10px;
                        padding-right: 4px;
                        spacing: 6px;
                        Text {
                            text: root.country_filter_text;
                            color: ItSpaceTheme.info;
                            font-size: 12px;
                            font-weight: 700;
                            vertical-alignment: center;
                        }
                        Rectangle {
                            width: 20px;
                            height: 20px;
                            y: 6px;
                            border-radius: 10px;
                            background: chip_clear_touch.has-hover ? #f2555a.transparentize(0.6) : transparent;
                            chip_clear_touch := TouchArea {
                                mouse-cursor: pointer;
                                clicked => { root.country_filter_cleared(); }
                            }
                            Text {
                                text: "✕";
                                color: chip_clear_touch.has-hover ? #ffffff : ItSpaceTheme.foreground.transparentize(0.4);
                                font-size: 11.5px;
                                horizontal-alignment: center;
                                vertical-alignment: center;
                                width: parent.width;
                                height: parent.height;
                            }
                        }
                    }
                }
                ToolbarSwitch {
                    text: "Listeners";
                    checked: root.show_listening;
                    toggled(value) => {
                        root.show_listening = value;
                        root.listening_toggled(value);
                    }
                }
                ToolbarButton {
                    text: root.paused ? "Resume" : "Pause";
                    prominent: root.paused;
                    clicked => { root.pause_toggled(!root.paused); }
                }
                ToolbarButton {
                    text: "Tray";
                    clicked => { root.hide_to_tray(); }
                }
                HorizontalLayout {
                    spacing: 4px;
                    height: 32px;
                    horizontal-stretch: 0;
                    assistant_review_button := ToolbarButton {
                        text: "Assistant";
                        prominent: root.assistant_review_visible;
                        clicked => { root.assistant_toggle(); }
                    }
                    if root.assistant_badge_text != "": badge_slot := Rectangle {
                        width: badge_pill.width;
                        height: 32px;
                        badge_pill := Rectangle {
                            x: 0px;
                            y: 7px;
                            width: max(root.assistant_badge_text.character-count <= 1 ? 24px : root.assistant_badge_text.character-count == 2 ? 30px : root.assistant_badge_text.character-count == 3 ? 37px : 44px, assistant_badge.preferred-width + 18px);
                            height: 18px;
                            border-radius: 8px;
                            border-width: 1px;
                            border-color: ItSpaceTheme.surface-opaque;
                            background: ItSpaceTheme.danger;
                            assistant_badge := Text {
                                width: parent.width;
                                height: parent.height;
                                text: root.assistant_badge_text;
                                color: #ffffff;
                                font-size: 11px;
                                font-weight: 750;
                                horizontal-alignment: center;
                                vertical-alignment: center;
                            }
                        }
                    }
                }
                toolbar_interface_button := Rectangle {
                    width: 158px;
                    height: 32px;
                    border-radius: 8px;
                    border-width: 1px;
                    border-color: toolbar_interface_touch.has-hover || root.interface_dropdown_open ? ItSpaceTheme.accent.transparentize(0.18) : ItSpaceTheme.control-border;
                    background: root.interface_dropdown_open ? ItSpaceTheme.control-active : (toolbar_interface_touch.has-hover ? ItSpaceTheme.control-hover : ItSpaceTheme.control);
                    toolbar_interface_touch := TouchArea {
                        mouse-cursor: pointer;
                        clicked => {
                            root.interface_dropdown_x = toolbar_interface_touch.absolute-position.x - 188px;
                            root.interface_dropdown_y = toolbar_interface_touch.absolute-position.y;
                            root.interface_dropdown_open = !root.interface_dropdown_open;
                        }
                    }
                    HorizontalLayout {
                        padding-left: 9px;
                        padding-right: 8px;
                        spacing: 5px;
                        Text {
                            text: root.selected_interface_text;
                            color: root.interface_dropdown_open ? ItSpaceTheme.info : ItSpaceTheme.foreground;
                            font-size: 12px;
                            font-weight: 700;
                            vertical-alignment: center;
                            horizontal-stretch: 1;
                            overflow: elide;
                        }
                        Text { text: "▾"; color: ItSpaceTheme.foreground.transparentize(0.35); font-size: 11.5px; vertical-alignment: center; }
                    }
                }
                Rectangle { horizontal-stretch: 1; }
                if root.current_tab != 10: ToolbarPill {
                    label: "Group";
                    value: root.group_index == 1 ? "Domain" : root.group_index == 2 ? "Country" : "Application";
                    clicked => { root.group_selected(root.group_index == 2 ? 0 : root.group_index + 1); }
                }
                if root.current_tab != 10: ToolbarPill {
                    label: "Sort";
                    value: root.sort_index == 1 ? "Name" : root.sort_index == 2 ? "Count" : "Activity";
                    clicked => { root.sort_selected(root.sort_index == 2 ? 0 : root.sort_index + 1); }
                }
                ToolbarPill {
                    label: "Refresh";
                    value: root.refresh_index == 0 ? "1s" : root.refresh_index == 2 ? "5s" : root.refresh_index == 3 ? "10s" : "2s";
                    clicked => { root.refresh_selected(root.refresh_index == 3 ? 0 : root.refresh_index + 1); }
                }
                ToolbarSwitch {
                    text: "Dark";
                    checked: root.dark_theme;
                    toggled(value) => {
                        root.dark_theme = value;
                        root.apply_theme();
                        root.theme_changed(value);
                    }
                }
                Rectangle {
                    width: 32px;
                    height: 32px;
                    border-radius: 16px;
                    background: help_touch.has-hover ? ItSpaceTheme.accent.transparentize(0.25) : ItSpaceTheme.accent.transparentize(0.78);
                    border-width: 1px;
                    border-color: ItSpaceTheme.accent.transparentize(0.42);
                    help_touch := TouchArea {
                        mouse-cursor: pointer;
                        clicked => { root.help_requested(); }
                    }
                    Text {
                        text: "?";
                        width: parent.width;
                        height: parent.height;
                        horizontal-alignment: center;
                        vertical-alignment: center;
                        color: help_touch.has-hover ? ItSpaceTheme.navy : ItSpaceTheme.foreground;
                        font-size: 14px;
                        font-weight: 700;
                    }
                }
            }

            }
            VerticalLayout {
                vertical-stretch: 1;
                spacing: 0px;

                ScrollView {
                    height: 42px;
                    horizontal-stretch: 1;
                    content-width: max(tab_buttons.preferred-width + 8px, root.width - 20px);
                Rectangle {
                    width: max(tab_buttons.preferred-width + 8px, root.width - 20px);
                    height: 42px;
                    background: ItSpaceTheme.surface.transparentize(0.32);
                    tab_buttons := HorizontalLayout {
                        padding: 4px;
                        spacing: 3px;
                        IconTabButton {
                            title: "Overview";
                            icon: @image-url("../assets/tabs/overview.svg");
                            selected: root.current_tab == 0;
                            clicked => { root.current_tab = 0; }
                        }
                        IconTabButton {
                            title: "Connections";
                            icon: @image-url("../assets/tabs/connections.svg");
                            selected: root.current_tab == 1;
                            clicked => { root.current_tab = 1; }
                        }
                        IconTabButton {
                            title: "Network graph";
                            icon: @image-url("../assets/tabs/network.svg");
                            selected: root.current_tab == 11;
                            clicked => { root.current_tab = 11; }
                        }
                        IconTabButton {
                            title: "Apps";
                            icon: @image-url("../assets/tabs/apps.svg");
                            selected: root.current_tab == 2;
                            clicked => { root.current_tab = 2; }
                        }
                        IconTabButton {
                            title: "Favorites";
                            icon: @image-url("../assets/tabs/favorites.svg");
                            selected: root.current_tab == 3;
                            clicked => { root.current_tab = 3; }
                        }
                        IconTabButton {
                            title: "Intelligence";
                            icon: @image-url("../assets/tabs/intelligence.svg");
                            selected: root.current_tab == 4;
                            clicked => { root.current_tab = 4; }
                        }
                        IconTabButton {
                            title: "Security";
                            icon: @image-url("../assets/tabs/security.svg");
                            selected: root.current_tab == 5;
                            clicked => { root.current_tab = 5; }
                        }
                        IconTabButton {
                            title: "Adblock";
                            icon: @image-url("../assets/tabs/adblock.svg");
                            selected: root.current_tab == 6;
                            clicked => { root.current_tab = 6; }
                        }
                        IconTabButton {
                            title: "Firewall";
                            icon: @image-url("../assets/tabs/firewall.svg");
                            selected: root.current_tab == 7;
                            clicked => { root.current_tab = 7; }
                        }
                        IconTabButton {
                            title: "Scorecard";
                            icon: @image-url("../assets/tabs/scorecard.svg");
                            selected: root.current_tab == 10;
                            clicked => { root.current_tab = 10; }
                        }
                        IconTabButton {
                            title: "Events";
                            icon: @image-url("../assets/tabs/events.svg");
                            selected: root.current_tab == 8;
                            clicked => { root.current_tab = 8; }
                        }
                        IconTabButton {
                            title: "Settings";
                            icon: @image-url("../assets/tabs/settings.svg");
                            selected: root.current_tab == 9;
                            clicked => { root.current_tab = 9; }
                        }
                    }
                }

                }
                Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.9); }
                ScrollView {
                    vertical-stretch: 1;
                    horizontal-stretch: 1;
                    content-width: max(980px, root.width - 20px);
                    content-height: root.current_tab == 4 ? max(700px, root.height - 136px) : max(470px, root.height - 136px);
                    Rectangle {
                        width: max(980px, root.width - 20px);
                        height: root.current_tab == 4 ? max(700px, root.height - 136px) : max(470px, root.height - 136px);
                VerticalLayout {
                    width: parent.width;
                    height: parent.height;
                    if root.current_tab == 0:                     VerticalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 8px;
                        spacing: 8px;
                        Panel {
                            height: 238px;
                            VerticalLayout {
                                padding: 10px;
                                spacing: 6px;
                                HorizontalLayout {
                                    Text { text: "Network traffic"; color: ItSpaceTheme.foreground; font-size: 13px; font-weight: 700; }
                                    Rectangle { width: 10px; }
                                    for label[index] in ["Live", "24h", "7d", "30d"]: Rectangle {
                                        width: 38px;
                                        height: 20px;
                                        border-radius: 10px;
                                        border-width: 1px;
                                        border-color: root.chart_range_index == index ? ItSpaceTheme.download : ItSpaceTheme.foreground.transparentize(0.85);
                                        background: root.chart_range_index == index ? ItSpaceTheme.download.transparentize(0.8) : (range_touch.has-hover ? ItSpaceTheme.foreground.transparentize(0.93) : transparent);
                                        range_touch := TouchArea {
                                            mouse-cursor: pointer;
                                            clicked => { root.chart_range_selected(index); }
                                        }
                                        Text {
                                            text: label;
                                            color: root.chart_range_index == index ? ItSpaceTheme.info : ItSpaceTheme.foreground.transparentize(0.3);
                                            font-size: 12px;
                                            font-weight: 700;
                                            horizontal-alignment: center;
                                            vertical-alignment: center;
                                        }
                                    }
                                    if root.zoom_active: AppButton {
                                        text: "Reset zoom";
                                        height: 22px;
                                        clicked => { root.chart_reset_zoom(); }
                                    }
                                    Rectangle { width: 8px; }
                                    Rectangle { horizontal-stretch: 1; }
                                    LegendDot { dot_color: ItSpaceTheme.download; }
                                    Text { text: "download"; color: ItSpaceTheme.foreground; font-size: 13px; vertical-alignment: center; }
                                    Rectangle { width: 10px; }
                                    LegendDot { dot_color: ItSpaceTheme.teal; }
                                    Text { text: "upload"; color: ItSpaceTheme.foreground; font-size: 13px; vertical-alignment: center; }
                                    Rectangle { width: 18px; }
                                    Text { text: root.download_text; color: ItSpaceTheme.download; font-size: 14px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { width: 10px; }
                                    Text { text: root.upload_text; color: ItSpaceTheme.teal; font-size: 14px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { width: 16px; }
                                    Text { text: root.chart_totals_text; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 13px; vertical-alignment: center; }
                                    if root.chart_hover_text != "": Text { text: root.chart_hover_text; color: ItSpaceTheme.accent; font-size: 12px; font-weight: 700; vertical-alignment: center; }
                                }
                                HorizontalLayout {
                                    vertical-stretch: 1;
                                    spacing: 5px;
                                    VerticalLayout {
                                        width: 56px;
                                        Text { text: root.chart_max_text; color: ItSpaceTheme.foreground.transparentize(0.25); font-size: 12px; horizontal-alignment: right; }
                                        Rectangle { vertical-stretch: 1; }
                                        Text { text: root.chart_mid_text; color: ItSpaceTheme.foreground.transparentize(0.25); font-size: 12px; horizontal-alignment: right; }
                                        Rectangle { vertical-stretch: 1; }
                                        Text { text: "0 B/s"; color: ItSpaceTheme.foreground.transparentize(0.25); font-size: 12px; horizontal-alignment: right; }
                                    }
                                    VerticalLayout {
                                        horizontal-stretch: 1;
                                        spacing: 2px;
                                        Rectangle {
                                            vertical-stretch: 1;
                                            clip: true;
                                            background: transparent;
                                            Image {
                                                source: root.chart_image;
                                                width: parent.width;
                                                height: parent.height;
                                            }
                                            if root.chart_select_end >= 0: Rectangle {
                                                x: root.chart_select_start * parent.width;
                                                width: (root.chart_select_end - root.chart_select_start) * parent.width;
                                                height: parent.height;
                                                background: ItSpaceTheme.download.transparentize(0.8);
                                                border-width: 1px;
                                                border-color: ItSpaceTheme.download.transparentize(0.47);
                                            }
                                            chart_touch := TouchArea {
                                                mouse-cursor: crosshair;
                                                property <float> drag_start: -1;
                                                pointer-event(ev) => {
                                                    if (ev.kind == PointerEventKind.down) {
                                                        self.drag_start = self.mouse-x / self.width;
                                                        root.chart_drag_start(self.drag_start);
                                                    }
                                                    if (ev.kind == PointerEventKind.up) {
                                                        root.chart_drag_end(self.mouse-x / self.width);
                                                        self.drag_start = -1;
                                                    }
                                                }
                                                moved => {
                                                    if (self.pressed) {
                                                        root.chart_drag_update(self.mouse-x / self.width);
                                                    } else {
                                                        root.chart_hover(self.mouse-x / self.width);
                                                    }
                                                }
                                            }
                                        }
                                        HorizontalLayout {
                                            height: 15px;
                                            Text { text: root.chart_time_left; color: ItSpaceTheme.foreground.transparentize(0.25); font-size: 12px; }
                                            Rectangle { horizontal-stretch: 1; }
                                            Text { text: root.chart_time_mid; color: ItSpaceTheme.foreground.transparentize(0.25); font-size: 12px; }
                                            Rectangle { horizontal-stretch: 1; }
                                            Text { text: root.chart_time_right; color: ItSpaceTheme.foreground.transparentize(0.25); font-size: 12px; }
                                        }
                                    }
                                }
                            }
                        }
                        Text {
                            height: 20px;
                            text: root.stats_scope_text;
                            color: ItSpaceTheme.foreground.transparentize(0.35);
                            font-size: 12px;
                            vertical-alignment: center;
                        }
                        HorizontalLayout {
                            vertical-stretch: 1;
                            spacing: 8px;
                            SimpleList {
                                title: "Top apps";
                                kind: "app";
                                rows: root.top_app_rows;
                                horizontal-stretch: 1;
                                row_clicked(i, kind) => { root.overview_clicked(i, kind); }
                                row_action(i, kind, action) => { root.overview_action(i, kind, action); }
                            }
                            SimpleList {
                                title: "Top destinations";
                                kind: "host";
                                rows: root.top_host_rows;
                                horizontal-stretch: 1;
                                row_clicked(i, kind) => { root.overview_clicked(i, kind); }
                                row_action(i, kind, action) => { root.overview_action(i, kind, action); }
                            }
                            SimpleList {
                                title: "Top services";
                                kind: "service";
                                rows: root.top_service_rows;
                                horizontal-stretch: 1;
                                row_clicked(i, kind) => { root.overview_clicked(i, kind); }
                                row_action(i, kind, action) => { root.overview_action(i, kind, action); }
                            }
                        }
                    }

                    if root.current_tab == 1:                     HorizontalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 8px;
                        spacing: 8px;
                        VerticalLayout {
                            horizontal-stretch: 1;
                            spacing: 4px;
                            if root.zoom_active: Rectangle {
                                height: 32px;
                                border-radius: 6px;
                                background: ItSpaceTheme.download.transparentize(0.86);
                                HorizontalLayout {
                                    padding-left: 11px;
                                    padding-right: 11px;
                                    Text { text: root.zoom_text; color: ItSpaceTheme.download; font-size: 13px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    Text { text: "Reset from the chart"; color: ItSpaceTheme.foreground.transparentize(0.35); font-size: 12px; vertical-alignment: center; }
                                }
                            }
                            Rectangle {
                                height: 27px;
                                background: ItSpaceTheme.surface;
                                border-radius: 6px;
                                HorizontalLayout {
                                    padding-left: 10px;
                                    padding-right: 10px;
                                    spacing: 6px;
                                    HeaderText { text: "Connection"; width: root.conn_col_connection; }
                                    HeaderText { text: "Proto"; width: root.conn_col_proto; }
                                    HeaderText { text: "Local"; width: root.conn_col_local; }
                                    HeaderText { text: "Remote IP"; width: root.conn_col_ip; }
                                    HeaderText { text: "Port"; width: root.conn_col_port; }
                                    HeaderText { text: "Service"; width: root.conn_col_service; }
                                    HeaderText { text: "Country"; width: root.conn_col_country; }
                                    HeaderText { text: "ASN"; width: root.conn_col_asn; }
                                    HeaderText { text: "State"; horizontal-stretch: 1; }
                                }
                                ColumnResizer { x: 10px + root.conn_col_connection - 4px; target_width <=> root.conn_col_connection; floor_width: 120px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.conn_col_connection + 6px + root.conn_col_proto - 4px; target_width <=> root.conn_col_proto; floor_width: 42px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.conn_col_connection + root.conn_col_proto + 12px + root.conn_col_local - 4px; target_width <=> root.conn_col_local; floor_width: 48px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.conn_col_connection + root.conn_col_proto + root.conn_col_local + 18px + root.conn_col_ip - 4px; target_width <=> root.conn_col_ip; floor_width: 96px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.conn_col_connection + root.conn_col_proto + root.conn_col_local + root.conn_col_ip + 24px + root.conn_col_port - 4px; target_width <=> root.conn_col_port; floor_width: 46px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.conn_col_connection + root.conn_col_proto + root.conn_col_local + root.conn_col_ip + root.conn_col_port + 30px + root.conn_col_service - 4px; target_width <=> root.conn_col_service; floor_width: 72px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.conn_col_connection + root.conn_col_proto + root.conn_col_local + root.conn_col_ip + root.conn_col_port + root.conn_col_service + 36px + root.conn_col_country - 4px; target_width <=> root.conn_col_country; floor_width: 44px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.conn_col_connection + root.conn_col_proto + root.conn_col_local + root.conn_col_ip + root.conn_col_port + root.conn_col_service + root.conn_col_country + 42px + root.conn_col_asn - 4px; target_width <=> root.conn_col_asn; floor_width: 88px; resized => { root.column_layout_changed(); } }
                            }
                            ListView {
                                vertical-stretch: 1;
                                for row[i] in root.conn_rows: Rectangle {
                                    height: row.is_group ? 37px : 34px;
                                    border-radius: 5px;
                                    background: row.selected ? ItSpaceTheme.accent.transparentize(0.72) : row.is_group ? ItSpaceTheme.surface : transparent;
                                    conn_context_menu := ContextMenuArea {
                                        Menu {
                                            MenuItem { title: "Details"; activated => { conn_context_menu.close(); root.conn_action(i, "details"); } }
                                            MenuItem { title: "Add app to favorites"; enabled: !row.is_group || row.group_kind == 0; activated => { conn_context_menu.close(); root.conn_action(i, "fav-app"); } }
                                            MenuItem { title: "Add host to favorites"; enabled: !row.is_group; activated => { conn_context_menu.close(); root.conn_action(i, "fav-host"); } }
                                            MenuSeparator {}
                                            MenuItem { title: "Allow destination in firewall"; enabled: !row.is_group; activated => { conn_context_menu.close(); root.conn_action(i, "fw-allow"); } }
                                            MenuItem { title: "Block destination in firewall"; enabled: !row.is_group; activated => { conn_context_menu.close(); root.conn_action(i, "fw-block"); } }
                                            MenuItem { title: "Explain firewall decision"; enabled: !row.is_group; activated => { conn_context_menu.close(); root.conn_action(i, "fw-why"); } }
                                            MenuSeparator {}
                                            MenuItem { title: "Copy remote endpoint"; enabled: !row.is_group; activated => { conn_context_menu.close(); root.conn_action(i, "copy-remote"); } }
                                            MenuItem { title: "Copy remote address"; enabled: !row.is_group; activated => { conn_context_menu.close(); root.conn_action(i, "copy-address"); } }
                                            MenuItem { title: "Copy process path"; enabled: !row.is_group; activated => { conn_context_menu.close(); root.conn_action(i, "copy-path"); } }
                                            MenuSeparator {}
                                            MenuItem { title: row.expanded ? "Collapse group" : "Expand group"; enabled: row.is_group; activated => { conn_context_menu.close(); root.conn_clicked(i); } }
                                        }
                                        Rectangle {
                                            background: transparent;
                                            TouchArea { clicked => { root.conn_clicked(i); } }
                                            HorizontalLayout {
                                                padding-left: 10px;
                                                padding-right: 10px;
                                                spacing: 6px;
                                                Rectangle {
                                                    width: root.conn_col_connection;
                                                    background: transparent;
                                                    clip: true;
                                                    HorizontalLayout {
                                                        spacing: 5px;
                                                        Rectangle { width: row.depth * 16px; }
                                                        Text {
                                                            text: row.is_group ? (row.expanded ? "▾" : "▸") : "";
                                                            width: 13px;
                                                            color: ItSpaceTheme.foreground;
                                                            font-size: 12px;
                                                            vertical-alignment: center;
                                                        }
                                                        Rectangle {
                                                            width: 20px;
                                                            background: transparent;
                                                            Image {
                                                                source: row.icon;
                                                                width: 17px;
                                                                height: 17px;
                                                                x: (parent.width - self.width) / 2;
                                                                y: (parent.height - self.height) / 2;
                                                            }
                                                            if row.tone == 1: Rectangle {
                                                                width: 8px;
                                                                height: 8px;
                                                                x: parent.width - 9px;
                                                                y: 2px;
                                                                border-radius: 4px;
                                                                background: #f2555a;
                                                                border-width: 1px;
                                                                border-color: ItSpaceTheme.background;
                                                            }
                                                            Image {
                                                                source: row.category_icon;
                                                                width: 9px;
                                                                height: 9px;
                                                                x: parent.width - 10px;
                                                                y: parent.height - 11px;
                                                                image-fit: contain;
                                                            }
                                                        }
                                                        Text {
                                                            text: row.is_group ? row.label + "  ·  " + row.count : row.label;
                                                            horizontal-stretch: 1;
                                                            overflow: elide;
                                                            color: row.tone == 1 ? #f2555a : row.tone == 2 ? ItSpaceTheme.warning-text : row.tone == 3 ? ItSpaceTheme.success : ItSpaceTheme.foreground;
                                                            font-size: 14px;
                                                            font-weight: row.is_group ? 700 : 400;
                                                            vertical-alignment: center;
                                                        }
                                                    }
                                                }
                                                RowText { text: row.proto; width: root.conn_col_proto; }
                                                RowText { text: row.local; width: root.conn_col_local; }
                                                RowText { text: row.ip; width: root.conn_col_ip; }
                                                RowText { text: row.port; width: root.conn_col_port; }
                                                RowText { text: row.service; width: root.conn_col_service; }
                                                RowText { text: row.country; width: root.conn_col_country; color: row.country == "LAN" ? ItSpaceTheme.success : ItSpaceTheme.foreground; }
                                                RowText { text: row.asn; width: root.conn_col_asn; color: ItSpaceTheme.foreground.transparentize(0.18); }
                                                RowText { text: row.state; horizontal-stretch: 1; }
                                            }
                                        }
                                    }
                                }
                            }
                            Rectangle {
                                height: 34px;
                                border-radius: 5px;
                                background: ItSpaceTheme.surface;
                                HorizontalLayout {
                                    padding-left: 10px;
                                    padding-right: 10px;
                                    spacing: 8px;
                                    LegendDot { dot_color: #f2555a; }
                                    Text { text: "malware / blacklist"; color: ItSpaceTheme.foreground; font-size: 12px; vertical-alignment: center; }
                                    Rectangle { width: 9px; }
                                    LegendDot { dot_color: ItSpaceTheme.warning; }
                                    Text { text: "favorite"; color: ItSpaceTheme.foreground; font-size: 12px; vertical-alignment: center; }
                                    Rectangle { width: 9px; }
                                    LegendDot { dot_color: ItSpaceTheme.success; }
                                    Text { text: "local network"; color: ItSpaceTheme.foreground; font-size: 12px; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    Text { text: "right-click a row for details"; color: ItSpaceTheme.foreground.transparentize(0.22); font-size: 12px; vertical-alignment: center; }
                                }
                            }
                        }
                    }

                    if root.current_tab == 2:                     HorizontalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 8px;
                        spacing: 8px;
                        VerticalLayout {
                            horizontal-stretch: 1;
                            spacing: 4px;
                            Rectangle {
                                height: 27px;
                                background: ItSpaceTheme.surface;
                                border-radius: 6px;
                                HorizontalLayout {
                                    padding-left: 10px; padding-right: 10px; spacing: 8px;
                                    HeaderText { text: "Application"; width: root.app_col_application; }
                                    HeaderText { text: "Connections"; width: root.app_col_connections; }
                                    HeaderText { text: "Destinations"; width: root.app_col_destinations; }
                                    HeaderText { text: "Captured"; width: root.app_col_captured; }
                                    HeaderText { text: "Remote ports"; horizontal-stretch: 1; }
                                }
                                ColumnResizer { x: 10px + root.app_col_application - 4px; target_width <=> root.app_col_application; floor_width: 140px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.app_col_application + 8px + root.app_col_connections - 4px; target_width <=> root.app_col_connections; floor_width: 74px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.app_col_application + root.app_col_connections + 16px + root.app_col_destinations - 4px; target_width <=> root.app_col_destinations; floor_width: 82px; resized => { root.column_layout_changed(); } }
                                ColumnResizer { x: 10px + root.app_col_application + root.app_col_connections + root.app_col_destinations + 24px + root.app_col_captured - 4px; target_width <=> root.app_col_captured; floor_width: 82px; resized => { root.column_layout_changed(); } }
                            }
                            ListView {
                                vertical-stretch: 1;
                                for row[i] in root.app_rows: Rectangle {
                                    height: 34px;
                                    border-radius: 5px;
                                    background: row.selected ? ItSpaceTheme.accent.transparentize(0.72) : transparent;
                                    app_context_menu := ContextMenuArea {
                                        Menu {
                                            MenuItem { title: "Details"; activated => { app_context_menu.close(); root.app_action(i, "details"); } }
                                            MenuItem { title: "Open in Connections"; activated => { app_context_menu.close(); root.app_action(i, "connections"); } }
                                            MenuItem { title: "Copy app name"; activated => { app_context_menu.close(); root.app_action(i, "copy-app"); } }
                                            MenuItem { title: "Copy executable path"; activated => { app_context_menu.close(); root.app_action(i, "copy-path"); } }
                                            MenuSeparator {}
                                            MenuItem { title: "Add app to favorites"; activated => { app_context_menu.close(); root.app_action(i, "fav-app"); } }
                                        }
                                        Rectangle {
                                            background: transparent;
                                            TouchArea { clicked => { root.app_clicked(i); } }
                                            HorizontalLayout {
                                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                                Rectangle {
                                                    width: root.app_col_application;
                                                    clip: true;
                                                    background: transparent;
                                                    HorizontalLayout {
                                                        padding-left: row.is_child ? 24px : 0px;
                                                        spacing: 5px;
                                                        Text {
                                                            text: row.expandable ? (row.expanded ? "▾" : "▸") : "";
                                                            width: 14px;
                                                            color: ItSpaceTheme.accent;
                                                            font-size: 12px;
                                                            vertical-alignment: center;
                                                        }
                                                        Rectangle {
                                                            width: row.is_child ? 0px : 21px;
                                                            background: transparent;
                                                            Image {
                                                                source: row.icon;
                                                                width: 18px;
                                                                height: 18px;
                                                                x: (parent.width - self.width) / 2;
                                                                y: (parent.height - self.height) / 2;
                                                            }
                                                        }
                                                        RowText { text: row.app; horizontal-stretch: 1; color: row.is_child ? ItSpaceTheme.foreground.transparentize(0.25) : ItSpaceTheme.foreground; font-size: 14px; }
                                                    }
                                                }
                                                RowText { text: row.conns; width: root.app_col_connections; }
                                                RowText { text: row.dests; width: root.app_col_destinations; color: row.is_child ? ItSpaceTheme.foreground.transparentize(0.2) : ItSpaceTheme.foreground; }
                                                RowText { text: row.volume; width: root.app_col_captured; color: ItSpaceTheme.download; }
                                                RowText { text: row.ports; horizontal-stretch: 1; }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if root.current_tab == 3:                     VerticalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 9px;
                        spacing: 8px;
                        Rectangle {
                            height: 31px;
                            background: ItSpaceTheme.surface;
                            border-radius: 6px;
                            HorizontalLayout {
                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                HeaderText { text: "Favorite"; horizontal-stretch: 1; }
                                HeaderText { text: "Type"; width: 72px; }
                                HeaderText { text: "Connections"; width: 100px; }
                                HeaderText { text: "Destinations"; width: 105px; }
                                HeaderText { text: "Captured"; width: 128px; }
                                HeaderText { text: "Remote ports"; width: 180px; }
                                HeaderText { text: ""; width: 82px; }
                            }
                        }
                        ListView {
                            vertical-stretch: 1;
                            for row[i] in root.favorite_rows: Rectangle {
                                height: 40px;
                                border-radius: 7px;
                                background: row.selected ? ItSpaceTheme.accent.transparentize(0.74) : transparent;
                                TouchArea { clicked => { root.favorite_clicked(i); } }
                                HorizontalLayout {
                                    padding-left: 10px; padding-right: 10px; spacing: 8px;
                                    HorizontalLayout {
                                        horizontal-stretch: 1;
                                        spacing: 8px;
                                        Rectangle {
                                            width: 25px;
                                            background: transparent;
                                            Image {
                                                source: row.kind == "app" ? row.icon : @image-url("../assets/tabs/favorites.svg");
                                                width: 21px;
                                                height: 21px;
                                                x: (parent.width - self.width) / 2;
                                                y: (parent.height - self.height) / 2;
                                            }
                                        }
                                        RowText { text: row.value; horizontal-stretch: 1; font-size: 14px; font-weight: 650; }
                                    }
                                    RowText { text: row.kind; width: 72px; color: ItSpaceTheme.foreground.transparentize(0.2); }
                                    RowText { text: row.connections; width: 100px; }
                                    RowText { text: row.destinations; width: 105px; }
                                    RowText { text: row.volume; width: 128px; color: ItSpaceTheme.download; }
                                    RowText { text: row.ports; width: 180px; color: ItSpaceTheme.foreground.transparentize(0.16); }
                                    Rectangle {
                                        width: 82px;
                                        background: transparent;
                                        AppButton {
                                            text: "Remove";
                                            compact: true;
                                            width: 68px;
                                            height: 26px;
                                            x: (parent.width - self.width) / 2;
                                            y: (parent.height - self.height) / 2;
                                            clicked => { root.favorite_delete(row.id); }
                                        }
                                    }
                                }
                            }
                        }
                        if root.favorite_rows.length == 0: Text {
                            height: 44px;
                            text: "No favorites yet. Add applications or hosts from the connection and app context menus.";
                            color: ItSpaceTheme.foreground.transparentize(0.38);
                            font-size: 14px;
                            wrap: word-wrap;
                        }

                        Panel {
                            vertical-stretch: 1;
                            VerticalLayout {
                                padding: 9px;
                                spacing: 6px;
                                HorizontalLayout {
                                    height: 38px;
                                    VerticalLayout {
                                        horizontal-stretch: 1;
                                        spacing: 2px;
                                        Text { text: root.favorite_group_title; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; overflow: elide; }
                                        Text { text: root.favorite_group_subtitle; color: ItSpaceTheme.foreground.transparentize(0.36); font-size: 12.5px; overflow: elide; }
                                    }
                                    Text { text: "selected favorite group"; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 12px; vertical-alignment: center; }
                                }
                                Rectangle {
                                    height: 29px;
                                    background: ItSpaceTheme.surface;
                                    border-radius: 6px;
                                    HorizontalLayout {
                                        padding-left: 9px; padding-right: 9px; spacing: 7px;
                                        HeaderText { text: "Endpoint"; width: 210px; }
                                        HeaderText { text: "Application"; width: 155px; }
                                        HeaderText { text: "Remote IP"; width: 128px; }
                                        HeaderText { text: "Port"; width: 54px; }
                                        HeaderText { text: "Service"; width: 88px; }
                                        HeaderText { text: "CC"; width: 42px; }
                                        HeaderText { text: "Network / ASN"; width: 128px; }
                                        HeaderText { text: "Captured"; width: 108px; }
                                        HeaderText { text: "State"; horizontal-stretch: 1; }
                                    }
                                }
                                ListView {
                                    vertical-stretch: 1;
                                    for row in root.favorite_conn_rows: Rectangle {
                                        height: 34px;
                                        border-radius: 5px;
                                        background: transparent;
                                        HorizontalLayout {
                                            padding-left: 9px; padding-right: 9px; spacing: 7px;
                                            HorizontalLayout {
                                                width: 210px;
                                                spacing: 6px;
                                                Rectangle {
                                                    width: 21px;
                                                    background: transparent;
                                                    Image { source: row.icon; width: 17px; height: 17px; x: (parent.width - self.width) / 2; y: (parent.height - self.height) / 2; }
                                                }
                                                RowText { text: row.endpoint; horizontal-stretch: 1; }
                                            }
                                            RowText { text: row.app; width: 155px; color: ItSpaceTheme.foreground.transparentize(0.14); }
                                            RowText { text: row.ip; width: 128px; }
                                            RowText { text: row.port; width: 54px; }
                                            RowText { text: row.service; width: 88px; }
                                            RowText { text: row.country; width: 42px; color: row.country == "LAN" ? ItSpaceTheme.success : ItSpaceTheme.foreground; }
                                            RowText { text: row.asn; width: 128px; color: ItSpaceTheme.foreground.transparentize(0.2); }
                                            RowText { text: row.volume; width: 108px; color: ItSpaceTheme.download; }
                                            RowText { text: row.state; horizontal-stretch: 1; color: ItSpaceTheme.foreground.transparentize(0.14); }
                                        }
                                    }
                                }
                                if root.favorite_conn_rows.length == 0: Text {
                                    height: 38px;
                                    text: root.favorite_rows.length == 0 ? "The selected favorite's live connections, destinations, ports, protocols, services, geography, and captured bytes will appear here." : "No live connections currently match the selected favorite.";
                                    color: ItSpaceTheme.foreground.transparentize(0.38);
                                    font-size: 13px;
                                    wrap: word-wrap;
                                }
                            }
                        }
                    }

                    if root.current_tab == 4:                     VerticalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 10px;
                        spacing: 9px;

                        HorizontalLayout {
                            height: 92px;
                            spacing: 8px;
                            SecurityCard {
                                title: "Country database";
                                value: root.geo_country_status;
                                explanation: "Offline country lookup; managed in Settings → Threat intelligence.";
                            }
                            SecurityCard {
                                title: "ASN database";
                                value: root.geo_asn_status;
                                explanation: "Offline network-owner lookup; managed in Settings → Threat intelligence.";
                            }
                            SecurityCard {
                                title: "Enriched endpoints";
                                value: root.geo_coverage;
                                explanation: "Current public connections with country or ASN context.";
                            }
                        }

                        Panel {
                            vertical-stretch: 1;
                            VerticalLayout {
                                padding: 10px;
                                spacing: 6px;
                                HorizontalLayout {
                                    height: 27px;
                                    Text { text: "Endpoint countries"; color: ItSpaceTheme.foreground; font-size: 13px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    ToolbarSwitch {
                                        text: "Threats only";
                                        checked: root.threat_countries_only;
                                        toggled(value) => { root.threat_countries_toggled(value); }
                                    }
                                }
                                Rectangle {
                                    height: 30px;
                                    border-radius: 7px;
                                    background: ItSpaceTheme.foreground.transparentize(0.94);
                                    HorizontalLayout {
                                        padding-left: 14px;
                                        padding-right: 14px;
                                        spacing: 10px;
                                        HeaderText { text: ""; width: 40px; }
                                        HeaderText { text: "Code"; width: 46px; }
                                        HeaderText { text: "Country"; horizontal-stretch: 1; }
                                        HeaderText { text: "Direction"; width: 92px; }
                                        HeaderText { text: "Conns"; width: 64px; }
                                        HeaderText { text: "Est. volume"; width: 96px; }
                                        HeaderText { text: "First seen"; width: 76px; }
                                        HeaderText { text: "Last seen"; width: 76px; }
                                        HeaderText { text: "Network / ASN"; width: 330px; }
                                    }
                                }
                                ListView {
                                    vertical-stretch: 1;
                                    for row[index] in root.country_rows: Rectangle {
                                        height: 40px;
                                        border-radius: 7px;
                                        background: row.selected ? ItSpaceTheme.accent.transparentize(0.74) : transparent;
                                        country_touch := TouchArea {
                                            mouse-cursor: pointer;
                                            clicked => { root.map_entry_clicked(index); }
                                            double-clicked => { root.country_row_activated(index); }
                                        }
                                        HorizontalLayout {
                                            padding-left: 14px;
                                            padding-right: 14px;
                                            spacing: 10px;
                                            Rectangle {
                                                width: 40px;
                                                background: transparent;
                                                Rectangle {
                                                    x: 8px;
                                                    y: 11px;
                                                    width: 24px;
                                                    height: 18px;
                                                    border-radius: 2px;
                                                    clip: true;
                                                    background: ItSpaceTheme.foreground.transparentize(0.9);
                                                    if row.flag-x >= 0: Image {
                                                        x: -row.flag-x * 1px;
                                                        y: -row.flag-y * 1px;
                                                        width: 384px;
                                                        height: 288px;
                                                        source: @image-url("../assets/flags_sprite.png");
                                                        image-fit: fill;
                                                    }
                                                    if row.flag-x < 0 && row.code == "LAN": Path {
                                                        width: parent.width;
                                                        height: parent.height;
                                                        // Material-style home silhouette: crisp filled shape
                                                        // with door cutout proportions, no stroke.
                                                        viewbox-width: 24;
                                                        viewbox-height: 24;
                                                        fill: ItSpaceTheme.info;
                                                        MoveTo { x: 12; y: 3.2; }
                                                        LineTo { x: 22; y: 12; }
                                                        LineTo { x: 19.2; y: 12; }
                                                        LineTo { x: 19.2; y: 20.5; }
                                                        LineTo { x: 14.2; y: 20.5; }
                                                        LineTo { x: 14.2; y: 14.8; }
                                                        LineTo { x: 9.8; y: 14.8; }
                                                        LineTo { x: 9.8; y: 20.5; }
                                                        LineTo { x: 4.8; y: 20.5; }
                                                        LineTo { x: 4.8; y: 12; }
                                                        LineTo { x: 2; y: 12; }
                                                        Close {}
                                                    }
                                                    if row.flag-x < 0 && row.code != "LAN": Image {
                                                        source: row.icon;
                                                        x: 3px;
                                                        y: 0;
                                                        width: 18px;
                                                        height: 18px;
                                                        image-fit: contain;
                                                    }
                                                }
                                            }
                                            Text {
                                                text: row.code;
                                                width: 46px;
                                                color: ItSpaceTheme.foreground.transparentize(0.45);
                                                font-size: 12px;
                                                font-weight: 600;
                                                vertical-alignment: center;
                                            }
                                            HorizontalLayout {
                                                horizontal-stretch: 1;
                                                spacing: 7px;
                                                SelectableText {
                                                    text: row.country;
                                                    color: ItSpaceTheme.foreground;
                                                    font-size: 13px;
                                                    font-weight: 600;
                                                    horizontal-stretch: 1;
                                                    single-line: true; wrap: no-wrap;
                                                }
                                                if row.threat: Rectangle {
                                                    width: 8px;
                                                    height: 8px;
                                                    y: 16px;
                                                    border-radius: 4px;
                                                    background: #f2555a;
                                                }
                                            }
                                            Text {
                                                text: row.direction;
                                                width: 92px;
                                                color: row.direction == "incoming" ? ItSpaceTheme.info : ItSpaceTheme.teal;
                                                font-size: 12px;
                                                font-weight: 700;
                                                vertical-alignment: center;
                                            }
                                            Text {
                                                text: row.connections;
                                                width: 64px;
                                                color: ItSpaceTheme.foreground;
                                                font-size: 12.5px;
                                                vertical-alignment: center;
                                            }
                                            Text {
                                                text: row.volume;
                                                width: 96px;
                                                color: ItSpaceTheme.foreground;
                                                font-size: 12px;
                                                vertical-alignment: center;
                                            }
                                            Text {
                                                text: row.first-seen;
                                                width: 76px;
                                                color: ItSpaceTheme.foreground.transparentize(0.3);
                                                font-size: 12px;
                                                vertical-alignment: center;
                                            }
                                            Text {
                                                text: row.last-seen;
                                                width: 76px;
                                                color: ItSpaceTheme.foreground.transparentize(0.3);
                                                font-size: 12px;
                                                vertical-alignment: center;
                                            }
                                            SelectableText {
                                                text: row.asn;
                                                width: 330px;
                                                color: ItSpaceTheme.foreground.transparentize(0.25);
                                                font-size: 12px;
                                                single-line: true; wrap: no-wrap;
                                            }
                                        }
                                    }
                                }
                                if root.country_rows.length == 0: Text {
                                    text: "No enriched public endpoints yet. Install GeoIP databases in Settings → Threat intelligence and wait for outbound traffic.";
                                    color: ItSpaceTheme.foreground.transparentize(0.4);
                                    font-size: 12px;
                                }
                            }
                        }

                        HorizontalLayout {
                            height: 260px;
                            spacing: 9px;

                            Panel {
                                horizontal-stretch: 1;
                                VerticalLayout {
                                    padding: 10px;
                                    spacing: 7px;
                                    HorizontalLayout {
                                        height: 24px;
                                        Text { text: "LAN devices"; color: ItSpaceTheme.foreground; font-size: 13px; font-weight: 700; vertical-alignment: center; }
                                        Rectangle { horizontal-stretch: 1; }
                                        Text { text: "passively discovered neighbor and mDNS devices"; color: ItSpaceTheme.foreground.transparentize(0.35); font-size: 12px; vertical-alignment: center; }
                                    }
                                    HorizontalLayout {
                                        vertical-stretch: 1;
                                        spacing: 10px;
                                        VerticalLayout {
                                            horizontal-stretch: 1;
                                            spacing: 4px;
                                            Text { text: "Active endpoints"; color: ItSpaceTheme.foreground.transparentize(0.28); font-size: 12px; font-weight: 700; }
                                            Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.91); }
                                            ListView {
                                                vertical-stretch: 1;
                                                for row in root.lan_rows: Rectangle {
                                                    height: 38px;
                                                    border-radius: 7px;
                                                    background: ItSpaceTheme.foreground.transparentize(0.97);
                                                    HorizontalLayout {
                                                        padding-left: 8px;
                                                        padding-right: 8px;
                                                        spacing: 8px;
                                                        Rectangle {
                                                            width: 170px;
                                                            background: transparent;
                                                            clip: true;
                                                            Text { text: row.name; width: parent.width; height: parent.height; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 650; vertical-alignment: center; overflow: elide; }
                                                        }
                                                        Rectangle {
                                                            horizontal-stretch: 1;
                                                            background: transparent;
                                                            clip: true;
                                                            Text {
                                                                text: row.name == row.key ? row.detail : (row.detail == "" ? row.key : row.key + " · " + row.detail);
                                                                width: parent.width;
                                                                height: parent.height;
                                                                color: ItSpaceTheme.foreground.transparentize(0.42);
                                                                font-size: 12px;
                                                                vertical-alignment: center;
                                                                overflow: elide;
                                                            }
                                                        }
                                                        Text { text: row.count + " active"; width: 78px; color: ItSpaceTheme.success; font-size: 12.5px; font-weight: 700; horizontal-alignment: right; vertical-alignment: center; overflow: elide; }
                                                    }
                                                }
                                            }
                                            if root.lan_rows.length == 0: Text {
                                                height: 36px;
                                                text: "No active private endpoints.";
                                                color: ItSpaceTheme.foreground.transparentize(0.42);
                                                font-size: 12px;
                                                wrap: word-wrap;
                                            }
                                        }
                                        Rectangle { width: 1px; background: ItSpaceTheme.foreground.transparentize(0.9); }
                                        VerticalLayout {
                                            horizontal-stretch: 1;
                                            spacing: 4px;
                                            HorizontalLayout {
                                                height: 18px;
                                                Text { text: "Neighbors and mDNS"; color: ItSpaceTheme.foreground.transparentize(0.28); font-size: 12px; font-weight: 700; vertical-alignment: center; }
                                                Rectangle { horizontal-stretch: 1; }
                                                Text { text: "MAC"; width: 132px; color: ItSpaceTheme.foreground.transparentize(0.38); font-size: 12px; font-weight: 700; horizontal-alignment: right; vertical-alignment: center; }
                                            }
                                            Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.91); }
                                            ListView {
                                                vertical-stretch: 1;
                                                for row in root.lan_device_rows: Rectangle {
                                                    height: 38px;
                                                    border-radius: 7px;
                                                    background: ItSpaceTheme.foreground.transparentize(0.97);
                                                    HorizontalLayout {
                                                        padding-left: 8px;
                                                        padding-right: 8px;
                                                        spacing: 8px;
                                                        Rectangle {
                                                            width: 250px;
                                                            background: transparent;
                                                            clip: true;
                                                            Text { text: row.name; width: parent.width; height: parent.height; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 650; vertical-alignment: center; overflow: elide; }
                                                        }
                                                        Rectangle {
                                                            horizontal-stretch: 1;
                                                            background: transparent;
                                                            clip: true;
                                                            Text {
                                                                text: row.name == row.addresses ? row.rate : (row.rate == "" ? row.addresses : row.addresses + " · " + row.rate);
                                                                width: parent.width;
                                                                height: parent.height;
                                                                color: ItSpaceTheme.foreground.transparentize(0.42);
                                                                font-size: 12px;
                                                                vertical-alignment: center;
                                                                overflow: elide;
                                                            }
                                                        }
                                                        Text {
                                                            text: row.mac;
                                                            width: 132px;
                                                            color: ItSpaceTheme.foreground.transparentize(0.26);
                                                            font-size: 12px;
                                                            horizontal-alignment: right;
                                                            vertical-alignment: center;
                                                            overflow: elide;
                                                        }
                                                    }
                                                }
                                            }
                                            if root.lan_device_rows.length == 0: Text {
                                                height: 36px;
                                                text: "No neighbor entries available.";
                                                color: ItSpaceTheme.foreground.transparentize(0.42);
                                                font-size: 12px;
                                                wrap: word-wrap;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if root.current_tab == 5: VerticalLayout {
                        vertical-stretch: 1;
                        horizontal-stretch: 1;
                        padding: 10px;
                        spacing: 8px;

                        Panel {
                            height: 66px;
                            HorizontalLayout {
                                padding-left: 12px;
                                padding-right: 12px;
                                spacing: 13px;
                                VerticalLayout {
                                    width: 128px;
                                    spacing: 2px;
                                    Rectangle { height: 9px; }
                                    Text { text: "Security"; color: ItSpaceTheme.foreground; font-size: 16px; font-weight: 700; }
                                    Text { text: "local-only matching"; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; overflow: elide; }
                                }
                                Rectangle { width: 1px; background: ItSpaceTheme.foreground.transparentize(0.9); }
                                SecurityStatusItem {
                                    label: "Live matches";
                                    value: root.security_match_count;
                                    value-color: root.security_match_rows.length == 0 ? ItSpaceTheme.teal : #f2555a;
                                }
                                SecurityStatusItem {
                                    label: "Indicators";
                                    value: root.security_indicator_count;
                                }
                                SecurityStatusItem {
                                    label: "Feeds";
                                    value: root.security_source_count;
                                }
                                SecurityStatusItem {
                                    label: "Capture";
                                    value: root.capture_enabled ? "enabled" : "socket table";
                                    value-color: root.capture_enabled ? ItSpaceTheme.teal : ItSpaceTheme.warning-text;
                                }
                                SecurityStatusItem {
                                    label: "GeoIP / ASN";
                                    value: root.geo_country_status + " / " + root.geo_asn_status;
                                }
                                SecurityStatusItem {
                                    label: "Threat alerts";
                                    value: root.notify_blacklist ? "on" : "off";
                                    value-color: root.notify_blacklist ? ItSpaceTheme.teal : ItSpaceTheme.warning-text;
                                }
                            }
                        }

                        HorizontalLayout {
                            vertical-stretch: 1;
                            spacing: 8px;

                            VerticalLayout {
                                horizontal-stretch: 3;
                                spacing: 8px;

                                if root.security_match_rows.length == 0 || root.security_indicators_loading: Panel {
                                    height: 88px;
                                    HorizontalLayout {
                                        padding-left: 13px;
                                        padding-right: 13px;
                                        spacing: 11px;
                                        Rectangle {
                                            width: 34px;
                                            background: transparent;
                                            Rectangle {
                                                width: 30px;
                                                height: 30px;
                                                x: 2px;
                                                y: 29px;
                                                border-radius: 15px;
                                                background: ItSpaceTheme.teal.transparentize(0.84);
                                                Text {
                                                    text: root.security_indicators_loading ? "…" : "✓";
                                                    width: parent.width;
                                                    height: parent.height;
                                                    horizontal-alignment: center;
                                                    vertical-alignment: center;
                                                    color: root.security_indicators_loading ? ItSpaceTheme.warning-text : ItSpaceTheme.teal;
                                                    font-size: 16px;
                                                    font-weight: 700;
                                                }
                                            }
                                        }
                                        VerticalLayout {
                                            horizontal-stretch: 1;
                                            spacing: 3px;
                                            Rectangle { height: 22px; }
                                            Text { text: root.security_indicators_loading ? "Loading threat indicators" : "All clear"; color: root.security_indicators_loading ? ItSpaceTheme.warning-text : ItSpaceTheme.teal; font-size: 18px; font-weight: 700; }
                                            Text {
                                                text: root.security_indicators_loading ? "Preparing/updating local feed matching in the background; visible matches are not final until loading finishes." : "No current connection matches the local indicator set or a known malware service.";
                                                color: ItSpaceTheme.foreground.transparentize(0.2);
                                                font-size: 14px;
                                                overflow: elide;
                                            }
                                        }
                                    }
                                }
                                if root.security_match_rows.length == 0: Rectangle {
                                    vertical-stretch: 1;
                                    background: transparent;
                                }

                                if root.security_match_rows.length > 0: Panel {
                                    vertical-stretch: 1;
                                    VerticalLayout {
                                        padding: 8px;
                                        spacing: 4px;
                                        HorizontalLayout {
                                            height: 28px;
                                            padding-left: 8px;
                                            padding-right: 8px;
                                            Text { text: "Live matches"; color: ItSpaceTheme.foreground; font-size: 13px; font-weight: 700; vertical-alignment: center; }
                                            Rectangle { horizontal-stretch: 1; }
                                            Text { text: root.security_match_count + " active · click a row for details"; color: #f2555a; font-size: 12px; font-weight: 700; vertical-alignment: center; }
                                        }
                                        HorizontalLayout {
                                            height: 25px;
                                            padding-left: 8px;
                                            padding-right: 8px;
                                            spacing: 8px;
                                            HeaderText { text: "Application"; width: 140px; }
                                            HeaderText { text: "Endpoint"; horizontal-stretch: 1; }
                                            HeaderText { text: "Indicator"; width: 176px; }
                                            HeaderText { text: "Source"; width: 118px; }
                                        }
                                        Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.25); }
                                        ListView {
                                            vertical-stretch: 1;
                                            for row[i] in root.security_match_rows: Rectangle {
                                                height: 32px;
                                                border-radius: 5px;
                                                background: #f2555a.transparentize(0.92);
                                                TouchArea { mouse-cursor: pointer; clicked => { root.security_match_clicked(i); } }
                                                HorizontalLayout {
                                                    padding-left: 8px;
                                                    padding-right: 8px;
                                                    spacing: 8px;
                                                    RowText { text: row.app; width: 140px; color: #f2555a; font-weight: 700; }
                                                    SelectableText { text: row.endpoint; horizontal-stretch: 1; font-size: 12px; single-line: true; wrap: no-wrap; }
                                                    SelectableText { text: row.indicator; width: 176px; color: #f2555a; font-size: 12px; single-line: true; wrap: no-wrap; }
                                                    RowText { text: row.source; width: 118px; color: ItSpaceTheme.foreground.transparentize(0.18); font-size: 12px; }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            Panel {
                                horizontal-stretch: 2;
                                VerticalLayout {
                                    padding: 8px;
                                    spacing: 4px;
                                    HorizontalLayout {
                                        height: 28px;
                                        padding-left: 8px;
                                        padding-right: 8px;
                                        Text { text: "Threat-intelligence feeds"; color: ItSpaceTheme.foreground; font-size: 14.5px; font-weight: 700; vertical-alignment: center; }
                                        Rectangle { horizontal-stretch: 1; }
                                        Text { text: "per-source breakdown"; color: ItSpaceTheme.foreground.transparentize(0.3); font-size: 12px; vertical-alignment: center; }
                                    }
                                    HorizontalLayout {
                                        height: 25px;
                                        padding-left: 8px;
                                        padding-right: 8px;
                                        spacing: 7px;
                                        HeaderText { text: "Feed / source"; horizontal-stretch: 1; }
                                        HeaderText { text: "Items"; width: 64px; horizontal-alignment: right; }
                                        HeaderText { text: "Enabled"; width: 84px; horizontal-alignment: right; }
                                        HeaderText { text: "Hits"; width: 60px; horizontal-alignment: right; }
                                        HeaderText { text: "Last hit"; width: 92px; horizontal-alignment: right; }
                                    }
                                    Rectangle { height: 1px; background: ItSpaceTheme.foreground.transparentize(0.25); }
                                    if root.security_feed_rows.length > 0: ListView {
                                        vertical-stretch: 1;
                                        for row in root.security_feed_rows: Rectangle {
                                            height: 38px;
                                            border-radius: 5px;
                                            background: transparent;
                                            HorizontalLayout {
                                                padding-left: 8px;
                                                padding-right: 8px;
                                                spacing: 7px;
                                                RowText { text: row.source; horizontal-stretch: 1; font-size: 13px; }
                                                RowText { text: row.indicators; width: 64px; horizontal-alignment: right; font-size: 13px; }
                                                RowText { text: row.enabled; width: 84px; horizontal-alignment: right; font-size: 13px; color: ItSpaceTheme.foreground.transparentize(0.16); }
                                                RowText { text: row.matches; width: 60px; horizontal-alignment: right; font-size: 13px; color: row.matches == "0" ? ItSpaceTheme.foreground.transparentize(0.35) : #f2555a; }
                                                RowText { text: row.last-used; width: 92px; horizontal-alignment: right; font-size: 12px; color: ItSpaceTheme.foreground.transparentize(0.25); }
                                            }
                                        }
                                    }
                                    if root.security_feed_rows.length == 0: VerticalLayout {
                                        vertical-stretch: 1;
                                        spacing: 5px;
                                        Rectangle { vertical-stretch: 1; }
                                        Text {
                                            horizontal-alignment: center;
                                            text: "No threat-intelligence feeds imported yet.";
                                            color: ItSpaceTheme.foreground;
                                            font-size: 12.5px;
                                            font-weight: 700;
                                        }
                                        Text {
                                            horizontal-alignment: center;
                                            text: "Import URL or file feeds in Settings → Threat intelligence.";
                                            color: ItSpaceTheme.foreground.transparentize(0.28);
                                            font-size: 12px;
                                        }
                                        Rectangle { vertical-stretch: 1; }
                                    }
                                }
                            }
                        }

                        Panel {
                            height: 86px;
                            HorizontalLayout {
                                padding-left: 12px;
                                padding-right: 12px;
                                spacing: 10px;
                                Text { text: "Match history"; width: 112px; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 700; vertical-alignment: center; }
                                Rectangle { width: 1px; background: ItSpaceTheme.foreground.transparentize(0.9); }
                                if root.security_history_rows.length == 0: Text {
                                    horizontal-stretch: 1;
                                    text: "No blacklist or malware-service matches recorded yet.";
                                    color: ItSpaceTheme.foreground.transparentize(0.34);
                                    font-size: 13px;
                                    vertical-alignment: center;
                                    overflow: elide;
                                }
                                for row in root.security_history_rows: VerticalLayout {
                                    horizontal-stretch: 1;
                                    spacing: 2px;
                                    Rectangle { vertical-stretch: 1; }
                                    Text { text: row.time; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; font-weight: 700; overflow: elide; }
                                    SelectableText { text: row.text; horizontal-stretch: 1; color: ItSpaceTheme.foreground.transparentize(0.1); font-size: 13px; single-line: true; wrap: no-wrap; }
                                    Rectangle { vertical-stretch: 1; }
                                }
                            }
                        }
                    }


                    if root.current_tab == 6: VerticalLayout {
                        vertical-stretch: 1;
                        horizontal-stretch: 1;
                        padding: 10px;
                        spacing: 9px;

                        Panel {
                            height: 72px;
                            HorizontalLayout {
                                padding-left: 13px;
                                padding-right: 13px;
                                spacing: 12px;
                                VerticalLayout {
                                    horizontal-stretch: 1;
                                    spacing: 4px;
                                    Rectangle { vertical-stretch: 1; }
                                    Text { text: "DNS Adblock"; color: ItSpaceTheme.foreground; font-size: 17px; font-weight: 700; }
                                    Text {
                                        text: root.adblock_status_text;
                                        color: root.adblock_error_text == "" ? ItSpaceTheme.foreground.transparentize(0.3) : #f2555a;
                                        font-size: 12px;
                                        overflow: elide;
                                    }
                                    Rectangle { vertical-stretch: 1; }
                                }
                                VerticalLayout {
                                    spacing: 0px;
                                    Rectangle { vertical-stretch: 1; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        AppComboBox {
                                            width: 112px;
                                            model: ["Pause…", "5 minutes", "30 minutes", "Until restart"];
                                            current-index <=> root.adblock_pause_index;
                                            selected(_) => { root.adblock_pause_selected(self.current-index); }
                                        }
                                        if root.adblock_paused: ToolbarButton { text: "Resume"; clicked => { root.adblock_pause_selected(99); } }
                                        if !root.adblock_daemon_available: ToolbarButton {
                                            text: root.adblock_installing ? "Installing…" : "Install service";
                                            prominent: true;
                                            enabled: !root.adblock_installing && !root.adblock_uninstalling;
                                            clicked => {
                                                if !root.adblock_installing && !root.adblock_uninstalling {
                                                    root.adblock_install_open = true;
                                                }
                                            }
                                        }
                                        ToolbarButton { text: "Refresh"; clicked => { root.adblock_refresh(); } }
                                        ToolbarSwitch {
                                            text: root.adblock_enabled ? "Enabled" : "Disabled";
                                            checked: root.adblock_enabled;
                                            toggled(value) => { root.adblock_toggled(value); }
                                        }
                                    }
                                    Rectangle { vertical-stretch: 1; }
                                }
                            }
                        }

                        HorizontalLayout {
                            height: 82px;
                            spacing: 8px;
                            Panel {
                                horizontal-stretch: 1;
                                VerticalLayout {
                                    padding: 10px;
                                    spacing: 4px;
                                    Text { text: "Queries"; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; font-weight: 700; }
                                    Text { text: root.adblock_queries_text; color: ItSpaceTheme.foreground; font-size: 21px; font-weight: 700; }
                                    Text { text: "today"; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 12px; }
                                }
                            }
                            Panel {
                                horizontal-stretch: 1;
                                VerticalLayout {
                                    padding: 10px;
                                    spacing: 4px;
                                    Text { text: "Blocked"; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; font-weight: 700; }
                                    Text { text: root.adblock_blocked_text; color: #f2555a; font-size: 21px; font-weight: 700; }
                                    Text { text: root.adblock_percent_text + " of queries"; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 12px; }
                                }
                            }
                            Panel {
                                horizontal-stretch: 1;
                                VerticalLayout {
                                    padding: 10px;
                                    spacing: 4px;
                                    Text { text: "Active domains"; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; font-weight: 700; }
                                    Text { text: root.adblock_active_domains_text; color: ItSpaceTheme.foreground; font-size: 21px; font-weight: 700; }
                                    Text { text: "in the local query log"; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 12px; }
                                }
                            }
                            Panel {
                                horizontal-stretch: 1;
                                VerticalLayout {
                                    padding: 10px;
                                    spacing: 4px;
                                    Text { text: "Top blocked"; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; font-weight: 700; }
                                    Text { text: root.adblock_top_blocked_text; color: ItSpaceTheme.foreground; font-size: 13px; font-weight: 700; overflow: elide; }
                                    Text { text: "in the local query log"; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 12px; }
                                }
                            }
                            Panel {
                                horizontal-stretch: 1;
                                VerticalLayout {
                                    padding: 10px;
                                    spacing: 4px;
                                    Text { text: "Last update"; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; font-weight: 700; }
                                    Text { text: root.adblock_last_update_text; color: ItSpaceTheme.foreground; font-size: 15px; font-weight: 700; overflow: elide; }
                                    Text { text: root.adblock_rules_text + " compiled"; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 12px; overflow: elide; }
                                }
                            }
                        }

                        Panel {
                            height: 82px;
                            HorizontalLayout {
                                padding-left: 12px;
                                padding-right: 12px;
                                spacing: 8px;
                                Text { text: "Test a domain"; width: 95px; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 700; vertical-alignment: center; }
                                VerticalLayout {
                                    horizontal-stretch: 1;
                                    Rectangle { vertical-stretch: 1; }
                                    LineEdit {
                                        horizontal-stretch: 1;
                                        height: 34px;
                                        placeholder-text: "example.com";
                                        text <=> root.adblock_test_text;
                                    }
                                    Rectangle { vertical-stretch: 1; }
                                }
                                VerticalLayout {
                                    Rectangle { vertical-stretch: 1; }
                                    ToolbarButton { text: "Test"; clicked => { root.adblock_test_requested(); } }
                                    Rectangle { vertical-stretch: 1; }
                                }
                                Text {
                                    width: 310px;
                                    text: root.adblock_test_result;
                                    color: ItSpaceTheme.foreground.transparentize(0.14);
                                    font-size: 12px;
                                    vertical-alignment: center;
                                    overflow: elide;
                                }
                            }
                        }

                        Panel {
                            vertical-stretch: 1;
                            VerticalLayout {
                                padding: 8px;
                                spacing: 4px;
                                HorizontalLayout {
                                    height: 34px;
                                    spacing: 8px;
                                    Text { text: "Query log"; width: 72px; color: ItSpaceTheme.foreground; font-size: 14px; font-weight: 700; vertical-alignment: center; }
                                    LineEdit {
                                        horizontal-stretch: 1;
                                        height: 32px;
                                        placeholder-text: "Filter domain, rule, result, or type";
                                        text <=> root.adblock_query_filter;
                                        edited(text) => { root.adblock_query_filter_edited(text); }
                                    }
                                    ToolbarButton {
                                        text: "List settings";
                                        clicked => {
                                            root.current_tab = 9;
                                            root.settings_category = 3;
                                        }
                                    }
                                }
                                if root.adblock_selected_domain != "": HorizontalLayout {
                                    height: 34px;
                                    spacing: 8px;
                                    Text {
                                        horizontal-stretch: 1;
                                        text: root.adblock_selected_domain;
                                        color: ItSpaceTheme.foreground;
                                        font-size: 12.5px;
                                        font-weight: 700;
                                        vertical-alignment: center;
                                        overflow: elide;
                                    }
                                    ToolbarButton { text: "Copy"; clicked => { root.adblock_copy_selected(); } }
                                    ToolbarButton { text: "Allow"; clicked => { root.adblock_add_selected_rule(true); } }
                                    ToolbarButton { text: "Block"; clicked => { root.adblock_add_selected_rule(false); } }
                                    ToolbarButton {
                                        text: "Connections";
                                        clicked => {
                                            root.current_tab = 1;
                                            root.filter_text = root.adblock_selected_domain;
                                            root.filter_changed(root.adblock_selected_domain);
                                            root.adblock_selected_domain = "";
                                        }
                                    }
                                    ToolbarButton { text: "Close"; clicked => { root.adblock_selected_domain = ""; } }
                                }
                                Rectangle {
                                    height: 31px;
                                    background: ItSpaceTheme.surface;
                                    border-radius: 6px;
                                    clip: true;
                                    HorizontalLayout {
                                        padding-left: 10px; padding-right: 10px; spacing: 8px;
                                        HeaderText { text: "Time"; width: 86px; }
                                        Rectangle { width: 18px; }
                                        HeaderText { text: "Domain"; horizontal-stretch: 1; }
                                        HeaderText { text: "Known as"; width: 168px; }
                                        HeaderText { text: "Asked by"; width: 200px; }
                                        HeaderText { text: "Type"; width: 50px; }
                                        HeaderText { text: "Result"; width: 72px; }
                                        HeaderText { text: "Matching rule"; width: 148px; }
                                        HeaderText { text: "Actions"; width: 94px; }
                                    }
                                }
                                ListView {
                                    vertical-stretch: 1;
                                    for row[i] in root.adblock_query_rows: Rectangle {
                                        height: 29px;
                                        clip: true;
                                        HorizontalLayout {
                                            padding-left: 10px; padding-right: 10px; spacing: 8px;
                                            RowText { text: row.time; width: 86px; font-size: 12px; color: ItSpaceTheme.foreground.transparentize(0.3); }
                                            Rectangle {
                                                width: 18px;
                                                background: transparent;
                                                Image { source: row.icon; width: 16px; height: 16px; x: 0; y: (parent.height - self.height) / 2; image-fit: contain; }
                                            }
                                            SelectableText { text: row.name; horizontal-stretch: 1; font-size: 12.5px; single-line: true; wrap: no-wrap; }
                                            SelectableText { text: row.catalog; width: 168px; font-size: 12px; single-line: true; wrap: no-wrap; color: ItSpaceTheme.info; }
                                            SelectableText { text: row.client; width: 200px; font-size: 12px; single-line: true; wrap: no-wrap; color: ItSpaceTheme.foreground.transparentize(0.15); }
                                            RowText { text: row.query-type; width: 50px; font-size: 12px; }
                                            RowText { text: row.result; width: 72px; font-size: 12px; color: row.result == "blocked" ? #f2555a : ItSpaceTheme.success; }
                                            SelectableText { text: row.pattern; width: 148px; font-size: 12px; single-line: true; wrap: no-wrap; color: ItSpaceTheme.foreground.transparentize(0.2); }
                                            Rectangle {
                                                width: 94px;
                                                ToolbarButton {
                                                    text: "…";
                                                    width: 40px;
                                                    height: 24px;
                                                    y: 2px;
                                                    clicked => { root.adblock_selected_domain = row.name; }
                                                }
                                                ToolbarButton {
                                                    text: "info";
                                                    width: 46px;
                                                    height: 24px;
                                                    x: 44px;
                                                    y: 2px;
                                                    clicked => { root.adblock_query_details(i); }
                                                }
                                            }
                                        }
                                    }
                                }
                                if root.adblock_query_rows.length == 0: Text {
                                    height: 54px;
                                    text: "No daemon query log entries yet. Query logging can be limited or disabled in Settings → Adblock lists; entries stay on this machine and are capped at 500.";
                                    color: ItSpaceTheme.foreground.transparentize(0.36);
                                    font-size: 12px;
                                    horizontal-alignment: center;
                                    vertical-alignment: center;
                                    wrap: word-wrap;
                                }
                            }
                        }

                        Text {
                            height: 34px;
                            text: "DNS blocking cannot remove advertisements served from the same domain as the content. Applications using their own encrypted DNS can bypass it unless the optional DNS-bypass protection below is enabled (Linux firewall).";
                            color: ItSpaceTheme.foreground.transparentize(0.38);
                            font-size: 12px;
                            wrap: word-wrap;
                        }
                    }

                    if root.current_tab == 7: FirewallTab {
                        vertical-stretch: 1;
                        horizontal-stretch: 1;
                        status_text: root.firewall_status_text;
                        backend_text: root.firewall_backend_text;
                        section <=> root.firewall_section;
                        service_available: root.adblock_daemon_available;
                        service_installing: root.adblock_installing;
                        service_uninstalling: root.adblock_uninstalling;
                        error_text: root.firewall_error_text;
                        enabled: root.firewall_enabled;
                        active: root.firewall_active;
                        prompt_fail_open: root.firewall_prompt_fail_open;
                        prompt_timeout_index: root.firewall_prompt_timeout_index;
                        input_policy_index: root.firewall_input_policy_index;
                        mode_index: root.firewall_mode_index;
                        pending_confirmation: root.firewall_pending_confirmation;
                        pending_text: root.firewall_pending_text;
                        service_rows: root.firewall_service_rows;
                        listen_rows: root.firewall_listen_rows;
                        rule_rows: root.firewall_rule_rows;
                        rule_group_rows: root.firewall_rule_group_rows;
                        blocked_rows: root.firewall_blocked_rows;
                        forwarding_detected: root.firewall_forwarding_detected;
                        forwarding_enabled: root.firewall_forwarding_enabled;
                        forwarding_policy_index <=> root.firewall_forwarding_policy_index;
                        forwarding_zone_rows: root.firewall_forwarding_zone_rows;
                        forwarding_zone_counter_rows: root.firewall_forwarding_zone_counter_rows;
                        forwarded_device_rows: root.firewall_forwarded_device_rows;
                        device_rule_rows: root.firewall_device_rule_rows;
                        external_firewall_rows: root.firewall_external_firewall_rows;
                        device_rule_edit_id <=> root.firewall_device_rule_edit_id;
                        device_rule_device_ref <=> root.firewall_device_rule_device_ref;
                        device_rule_label <=> root.firewall_device_rule_label;
                        device_rule_identity <=> root.firewall_device_rule_identity;
                        device_rule_mac <=> root.firewall_device_rule_mac;
                        device_rule_ips <=> root.firewall_device_rule_ips;
                        device_rule_match_index <=> root.firewall_device_rule_match_index;
                        device_rule_direction_index <=> root.firewall_device_rule_direction_index;
                        device_rule_action_index <=> root.firewall_device_rule_action_index;
                        device_rule_action_model: root.firewall_device_rule_action_model;
                        device_rule_scope <=> root.firewall_device_rule_scope;
                        device_rule_protocol_index <=> root.firewall_device_rule_protocol_index;
                        device_rule_ports <=> root.firewall_device_rule_ports;
                        device_rule_interface <=> root.firewall_device_rule_interface;
                        device_rule_zone <=> root.firewall_device_rule_zone;
                        device_rule_zone_model: root.firewall_device_rule_zone_model;
                        device_rule_zone_index <=> root.firewall_device_rule_zone_index;
                        device_rule_group <=> root.firewall_device_rule_group;
                        device_rule_expiry_index <=> root.firewall_device_rule_expiry_index;
                        device_rule_note <=> root.firewall_device_rule_note;
                        device_rule_enabled <=> root.firewall_device_rule_enabled;
                        device_rule_preview <=> root.firewall_device_rule_preview;
                        device_rule_mac_supported: root.firewall_device_rule_mac_supported;
                        device_rule_protocol_supported: root.firewall_device_rule_protocol_supported;
                        device_rule_reject_supported: root.firewall_device_rule_reject_supported;
                        forwarding_traffic_detail: root.firewall_forwarding_traffic_detail;
                        forwarding_zone_edit_id <=> root.firewall_forwarding_zone_edit_id;
                        forwarding_zone_name <=> root.firewall_forwarding_zone_name;
                        forwarding_zone_interfaces <=> root.firewall_forwarding_zone_interfaces;
                        forwarding_zone_note <=> root.firewall_forwarding_zone_note;
                        forwarding_zone_enabled <=> root.firewall_forwarding_zone_enabled;
                        lan_dns_enabled <=> root.firewall_lan_dns_enabled;
                        lan_dns_interface <=> root.firewall_lan_dns_interface;
                        lan_dns_listen_address <=> root.firewall_lan_dns_listen_address;
                        lan_dns_allowed_subnets <=> root.firewall_lan_dns_allowed_subnets;
                        lan_dns_status_text: root.firewall_lan_dns_status_text;
                        lan_dns_dirty <=> root.firewall_lan_dns_dirty;
                        group_delete_confirm <=> root.firewall_group_delete_confirm;
                        group_name_text <=> root.firewall_group_name_text;
                        group_import_preview <=> root.firewall_group_import_preview;
                        ruleset_text: root.firewall_ruleset_text;
                        rule_edit_id <=> root.firewall_rule_edit_id;
                        rule_action_index <=> root.firewall_rule_action_index;
                        rule_direction_index <=> root.firewall_rule_direction_index;
                        rule_protocol_index <=> root.firewall_rule_protocol_index;
                        rule_destination <=> root.firewall_rule_destination;
                        catalog_service_model: root.firewall_catalog_service_model;
                        catalog_service_index <=> root.firewall_catalog_service_index;
                        catalog_service_expansion <=> root.firewall_catalog_service_expansion;
                        rule_ports <=> root.firewall_rule_ports;
                        rule_program <=> root.firewall_rule_program;
                        rule_program_pinned <=> root.firewall_rule_program_pinned;
                        rule_editor_availability: root.firewall_rule_editor_availability;
                        rule_user_index <=> root.firewall_rule_user_index;
                        rule_user_text <=> root.firewall_rule_user_text;
                        rule_interface <=> root.firewall_rule_interface;
                        rule_interface_index <=> root.firewall_rule_interface_index;
                        interface_model: root.firewall_interface_model;
                        rule_group <=> root.firewall_rule_group;
                        rule_note <=> root.firewall_rule_note;
                        rule_priority_high <=> root.firewall_rule_priority_high;
                        rule_lifetime_index <=> root.firewall_rule_lifetime_index;
                        rule_filter <=> root.firewall_rule_filter;
                        rule_sort_index <=> root.firewall_rule_sort_index;
                        risk_acknowledged <=> root.firewall_risk_acknowledged;
                        custom_name <=> root.firewall_custom_name;
                        custom_ports <=> root.firewall_custom_ports;
                        custom_protocol_index <=> root.firewall_custom_protocol_index;
                        custom_source_index <=> root.firewall_custom_source_index;
                        custom_cidr <=> root.firewall_custom_cidr;
                        custom_interface <=> root.firewall_custom_interface;
                        custom_anyone_confirmed <=> root.firewall_custom_anyone_confirmed;
                        tls_available: root.tls_available;
                        tls_enabled <=> root.tls_enabled;
                        tls_consent <=> root.tls_consent;
                        tls_fail_closed <=> root.tls_fail_closed;
                        tls_transparent_enabled <=> root.tls_transparent_enabled;
                        tls_quic_block <=> root.tls_quic_block;
                        tls_proxy_port_text <=> root.tls_proxy_port_text;
                        tls_scope_text <=> root.tls_scope_text;
                        tls_app_scope_text <=> root.tls_app_scope_text;
                        tls_never_intercept_text <=> root.tls_never_intercept_text;
                        tls_forwarded_devices_text <=> root.tls_forwarded_devices_text;
                        tls_lan_proxy_enabled <=> root.tls_lan_proxy_enabled;
                        tls_lan_proxy_acknowledged <=> root.tls_lan_proxy_acknowledged;
                        tls_lan_proxy_port_text <=> root.tls_lan_proxy_port_text;
                        tls_lan_proxy_bindings_text <=> root.tls_lan_proxy_bindings_text;
                        tls_lan_proxy_sources_text <=> root.tls_lan_proxy_sources_text;
                        tls_lan_proxy_block_udp443 <=> root.tls_lan_proxy_block_udp443;
                        tls_lan_proxy_candidates_text: root.tls_lan_proxy_candidates_text;
                        tls_lan_binding_model: root.tls_lan_binding_model;
                        tls_lan_proxy_endpoints_text: root.tls_lan_proxy_endpoints_text;
                        tls_lan_proxy_status_text: root.tls_lan_proxy_status_text;
                        tls_status_text: root.tls_status_text;
                        tls_stats_text: root.tls_stats_text;
                        tls_recent_text: root.tls_recent_text;
                        tls_error_text: root.tls_error_text;
                        encrypted_dns_index <=> root.adblock_encrypted_dns_index;
                        encrypted_custom_text <=> root.adblock_encrypted_custom_text;
                        encrypted_exceptions_text <=> root.adblock_encrypted_exceptions_text;
                        encrypted_timeout_text <=> root.adblock_encrypted_timeout_text;
                        encrypted_fallback <=> root.adblock_encrypted_fallback;
                        encrypted_status_text: root.adblock_encrypted_status_text;
                        encrypted_test_result_text: root.adblock_encrypted_test_result_text;
                        dns_bypass_enabled <=> root.dns_bypass_enabled;
                        dns_bypass_block_doh <=> root.dns_bypass_block_doh;
                        dns_bypass_exceptions_text <=> root.dns_bypass_exceptions_text;
                        dns_bypass_status_text: root.dns_bypass_status;
                        disable_all_confirm <=> root.firewall_disable_all_confirm;
                        enabled_toggled(enabled) => { root.firewall_enabled_toggled(enabled); }
                        input_policy_selected(index) => { root.firewall_input_policy_selected(index); }
                        mode_selected(index) => { root.firewall_mode_selected(index); }
                        prompt_fail_open_toggled(enabled) => { root.firewall_prompt_fail_open_toggled(enabled); }
                        prompt_timeout_selected(index) => { root.firewall_prompt_timeout_selected(index); }
                        service_toggled(id, enabled) => { root.firewall_service_toggled(id, enabled); }
                        confirm_apply() => { root.firewall_confirm_apply(); }
                        revert_apply() => { root.firewall_revert_apply(); }
                        add_custom_service() => { root.firewall_add_custom_service(); }
                        remove_service(id) => { root.firewall_remove_service(id); }
                        listen_allow(key) => { root.firewall_listen_allow(key); }
                        copy_ruleset() => { root.firewall_copy_ruleset(); }
                        encrypted_dns_selected(index) => { root.adblock_encrypted_dns_selected(index); }
                        encrypted_apply_custom() => { root.adblock_encrypted_apply_custom(); }
                        encrypted_fallback_toggled(enabled) => { root.adblock_encrypted_fallback_toggled(enabled); }
                        encrypted_test() => { root.adblock_encrypted_test(); }
                        encrypted_captive_portal() => { root.adblock_captive_portal(); }
                        dns_bypass_toggled(value) => { root.dns_bypass_toggled(value); }
                        dns_bypass_block_doh_toggled(value) => { root.dns_bypass_block_doh_toggled(value); }
                        dns_bypass_exceptions_changed(text) => { root.dns_bypass_exceptions_changed(text); }
                        save_rule() => { root.firewall_save_rule(); }
                        catalog_service_selected(index) => { root.firewall_catalog_service_selected(index); }
                        browse_rule_program() => { root.firewall_browse_rule_program(); }
                        edit_rule(id) => { root.firewall_edit_rule(id); }
                        duplicate_rule(id) => { root.firewall_duplicate_rule(id); }
                        clear_rule_form() => { root.firewall_clear_rule_form(); }
                        rule_toggled(id, enabled) => { root.firewall_rule_toggled(id, enabled); }
                        remove_rule(id) => { root.firewall_remove_rule(id); }
                        group_set_enabled(name, enabled) => { root.firewall_group_set_enabled(name, enabled); }
                        delete_group(name) => { root.firewall_delete_group(name); }
                        create_group() => { root.firewall_create_group(); }
                        rename_group(name) => { root.firewall_rename_group(name); }
                        export_group(name) => { root.firewall_export_group(name); }
                        import_group() => { root.firewall_import_group(); }
                        confirm_group_import() => { root.firewall_confirm_group_import(); }
                        cancel_group_import() => { root.firewall_cancel_group_import(); }
                        allow_blocked(id) => { root.firewall_allow_blocked(id); }
                        forwarding_enabled_toggled(enabled) => { root.firewall_forwarding_enabled_toggled(enabled); }
                        forwarding_policy_selected(index) => { root.firewall_forwarding_policy_selected(index); }
                        preview_device_rule() => { root.firewall_preview_device_rule(); }
                        save_device_rule() => { root.firewall_save_device_rule(); }
                        clear_device_rule_form() => { root.firewall_clear_device_rule_form(); }
                        edit_device_rule(id) => { root.firewall_edit_device_rule(id); }
                        device_rule_toggled(id, enabled) => { root.firewall_device_rule_toggled(id, enabled); }
                        remove_device_rule(id) => { root.firewall_remove_device_rule(id); }
                        move_device_rule(id, delta) => { root.firewall_move_device_rule(id, delta); }
                        quarantine_device_rule() => { root.firewall_quarantine_device_rule(); }
                        create_device_rule_from_address(address) => { root.firewall_create_device_rule_from_address(address); }
                        make_device_rule_from_blocked(id) => { root.firewall_make_device_rule_from_blocked(id); }
                        save_forwarding_zone() => { root.firewall_save_forwarding_zone(); }
                        clear_forwarding_zone_form() => { root.firewall_clear_forwarding_zone_form(); }
                        edit_forwarding_zone(id) => { root.firewall_edit_forwarding_zone(id); }
                        forwarding_zone_toggled(id, enabled) => { root.firewall_forwarding_zone_toggled(id, enabled); }
                        remove_forwarding_zone(id) => { root.firewall_remove_forwarding_zone(id); }
                        lan_dns_apply() => { root.firewall_lan_dns_apply(); }
                        tls_apply() => { root.tls_apply(); }
                        tls_copy_lan_endpoints() => { root.tls_copy_lan_endpoints(); }
                        tls_lan_binding_selected(index) => { root.tls_lan_binding_selected(index); }
                        tls_export_ca() => { root.tls_export_ca(); }
                        tls_rotate_ca() => { root.tls_rotate_ca(); }
                        refresh() => { root.firewall_refresh(); }
                        install_service() => { root.adblock_install_open = true; }
                        disable_all() => { root.firewall_disable_all(); }
                    }

                    if root.current_tab == 11: NetworkGraphTab {
                        vertical-stretch: 1;
                        horizontal-stretch: 1;
                        nodes: root.network_graph_nodes;
                        edges: root.network_graph_edges;
                        list_rows: root.network_graph_list_rows;
                        status_text: root.network_graph_status_text;
                        counts_text: root.network_graph_counts_text;
                        list_more_text: root.network_graph_list_more_text;
                        view_index <=> root.network_graph_view_index;
                        search_text <=> root.network_graph_search_text;
                        type_filter_index <=> root.network_graph_type_filter_index;
                        online_only <=> root.network_graph_online_only;
                        findings_only <=> root.network_graph_findings_only;
                        new_only <=> root.network_graph_new_only;
                        cluster_filter_index <=> root.network_graph_cluster_filter_index;
                        cluster_filter_model: root.network_graph_cluster_filter_model;
                        list_sort_column <=> root.network_graph_list_sort_column;
                        list_sort_ascending <=> root.network_graph_list_sort_ascending;
                        overlay_enabled: root.network_graph_overlay_enabled;
                        hover_card_text: root.network_graph_hover_card_text;
                        legend_new_text: root.network_graph_legend_new_text;
                        legend_unmanaged_text: root.network_graph_legend_unmanaged_text;
                        legend_dashed_text: root.network_graph_legend_dashed_text;
                        legend_thickness_text: root.network_graph_legend_thickness_text;
                        pan_x <=> root.network_graph_pan_x;
                        pan_y <=> root.network_graph_pan_y;
                        zoom <=> root.network_graph_zoom;
                        node_clicked(key) => { root.network_graph_node_clicked(key); }
                        node_hover_changed(key, hovered) => { root.network_graph_node_hover_changed(key, hovered); }
                        node_dragged(key, dx, dy) => { root.network_graph_node_dragged(key, dx, dy); }
                        node_drag_finished(key) => { root.network_graph_node_drag_finished(key); }
                        auto_layout_requested() => { root.network_graph_auto_layout(); }
                        fit_requested(width, height) => { root.network_graph_fit(width, height); }
                        overlay_toggled(enabled) => { root.network_graph_overlay_toggled(enabled); }
                        view_changed(index) => { root.network_graph_view_changed(index); }
                        search_edited(text) => { root.network_graph_search_edited(text); }
                        type_filter_selected(index) => { root.network_graph_type_filter_selected(index); }
                        online_only_toggled(enabled) => { root.network_graph_online_only_toggled(enabled); }
                        findings_only_toggled(enabled) => { root.network_graph_findings_only_toggled(enabled); }
                        new_only_toggled(enabled) => { root.network_graph_new_only_toggled(enabled); }
                        cluster_filter_selected(index) => { root.network_graph_cluster_filter_selected(index); }
                        clear_filters_requested() => { root.network_graph_clear_filters(); }
                        list_sort_clicked(column) => { root.network_graph_list_sort_clicked(column); }
                        list_row_clicked(key) => { root.network_graph_list_row_clicked(key); }
                    }

                    if root.current_tab == 10: ScorecardTab {
                        vertical-stretch: 1;
                        horizontal-stretch: 1;
                        rows: root.scorecard_rows;
                        marks: root.scorecard_mark_rows;
                        marks_open <=> root.scorecard_marks_open;
                        high_count: root.scorecard_high_count;
                        review_count: root.scorecard_review_count;
                        low_count: root.scorecard_low_count;
                        learning_status: root.scorecard_learning_status;
                        status_text: root.scorecard_status_text;
                        more_text: root.scorecard_more_text;
                        daemon_available: root.adblock_daemon_available;
                        sort_index <=> root.scorecard_sort_index;
                        band_filter <=> root.scorecard_band_filter;
                        mode_index <=> root.scorecard_mode_index;
                        needs_review_only <=> root.scorecard_needs_review_only;
                        new_this_week_only <=> root.scorecard_new_this_week_only;
                        newest_sort_label: root.scorecard_newest_sort_label;
                        new_this_week_label: root.scorecard_new_this_week_label;
                        new_tag_label: root.scorecard_new_tag_label;
                        col_score <=> root.scorecard_col_score;
                        col_band <=> root.scorecard_col_band;
                        col_app <=> root.scorecard_col_app;
                        col_destination <=> root.scorecard_col_destination;
                        col_reason <=> root.scorecard_col_reason;
                        col_unusual <=> root.scorecard_col_unusual;
                        col_suggestion <=> root.scorecard_col_suggestion;
                        refresh_requested() => { root.scorecard_refresh_requested(); }
                        export_requested() => { root.scorecard_export_csv(); }
                        sort_selected(index) => { root.scorecard_sort_selected(index); }
                        band_selected(index) => { root.scorecard_band_selected(index); }
                        mode_selected(index) => { root.scorecard_mode_selected(index); }
                        review_toggled(value) => { root.scorecard_review_toggled(value); }
                        new_this_week_toggled(value) => { root.scorecard_new_this_week_toggled(value); }
                        row_clicked(index) => { root.scorecard_row_clicked(index); }
                        row_action(index, action) => { root.scorecard_row_action(index, action); }
                        marks_toggled() => { root.scorecard_marks_toggled(); }
                        mark_removed(index) => { root.scorecard_mark_removed(index); }
                        column_layout_changed() => { root.column_layout_changed(); }
                    }

                    if root.current_tab == 8:                     VerticalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 8px;
                        spacing: 4px;
                        Rectangle {
                            height: 31px;
                            background: ItSpaceTheme.surface;
                            border-radius: 6px;
                            clip: true;
                            HorizontalLayout {
                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                HeaderText { text: "Time"; width: root.event_col_time; }
                                HeaderText { text: "Type"; width: root.event_col_type; }
                                HeaderText { text: "Event"; horizontal-stretch: 1; }
                            }
                            ColumnResizer { x: 10px + root.event_col_time - 4px; target_width <=> root.event_col_time; floor_width: 92px; resized => { root.column_layout_changed(); } }
                            ColumnResizer { x: 10px + root.event_col_time + 8px + root.event_col_type - 4px; target_width <=> root.event_col_type; floor_width: 72px; resized => { root.column_layout_changed(); } }
                        }
                        ListView {
                            vertical-stretch: 1;
                            for row in root.event_rows: Rectangle {
                                height: 30px;
                                clip: true;
                                HorizontalLayout {
                                    padding-left: 10px; padding-right: 10px; spacing: 8px;
                                    RowText { text: row.time; width: root.event_col_time; }
                                    RowText { text: row.kind; width: root.event_col_type; }
                                    SelectableText { text: row.text; horizontal-stretch: 1; font-size: 12.5px; single-line: true; wrap: no-wrap; }
                                }
                            }
                        }
                        Text {
                            height: 22px;
                            text: "Live connection starts appear first, followed by alerts, imports, GeoIP updates, and lifecycle messages. The live log is memory-only; alert and settings events are stored locally.";
                            color: ItSpaceTheme.foreground.transparentize(0.38);
                            font-size: 12px;
                            vertical-alignment: center;
                        }
                    }

                    if root.current_tab == 9: SettingsTab {
                        vertical-stretch: 1;
                        horizontal-stretch: 1;
                        settings_category <=> root.settings_category;
                        about_version: root.about_version;
                        about_changelog: root.about_changelog;
                        tray_backend_index <=> root.tray_backend_index;
                        tray_backend_visible: root.tray_backend_visible;
                        assistant_review_enabled <=> root.assistant_review_enabled;
                        assistant_learn_enabled <=> root.assistant_learn_enabled;
                        assistant_sensitivity_index <=> root.assistant_sensitivity_index;
                        assistant_group_enabled: root.assistant_group_enabled;
                        assistant_muted_rows: root.assistant_muted_rows;
                        assistant_pending_mute_visible: root.assistant_pending_mute_visible;
                        assistant_pending_mute_display: root.assistant_pending_mute_display;
                        assistant_pending_mute_detail: root.assistant_pending_mute_detail;
                        assistant_settings_focus: root.assistant_settings_focus;
                        assistant_settings_status_text: root.assistant_settings_status_text;
                        assistant_data_status_text: root.assistant_data_status_text;
                        assistant_restore_dismissed_enabled: root.assistant_restore_dismissed_enabled;
                        assistant_reset_confirm: root.assistant_reset_confirm;
                        assistant_clear_learned_confirm: root.assistant_clear_learned_confirm;
                        blacklist_rows: root.blacklist_rows;
                        adblock_list_rows: root.adblock_list_rows;
                        suggested_adblock_rows: root.suggested_adblock_rows;
                        adblock_daemon_available: root.adblock_daemon_available;
                        daemon_service_install_state_known: root.daemon_service_install_state_known;
                        daemon_service_installed: root.daemon_service_installed;
                        adblock_install_open <=> root.adblock_install_open;
                        adblock_installing: root.adblock_installing;
                        adblock_uninstall_open <=> root.adblock_uninstall_open;
                        adblock_uninstalling: root.adblock_uninstalling;
                        protection_service_text: root.protection_service_text;
                        protection_service_state_hint_text: root.protection_service_state_hint_text;
                        adblock_error_text: root.adblock_error_text;
                        adblock_notice_text: root.adblock_notice_text;
                        adblock_allow_text <=> root.adblock_allow_text;
                        adblock_block_text <=> root.adblock_block_text;
                        adblock_url_text <=> root.adblock_url_text;
                        adblock_update_index <=> root.adblock_update_index;
                        adblock_block_answer_index <=> root.adblock_block_answer_index;
                        adblock_query_log_index <=> root.adblock_query_log_index;
                        adblock_encrypted_dns_index <=> root.adblock_encrypted_dns_index;
                        adblock_encrypted_custom_text <=> root.adblock_encrypted_custom_text;
                        adblock_encrypted_exceptions_text <=> root.adblock_encrypted_exceptions_text;
                        adblock_encrypted_timeout_text <=> root.adblock_encrypted_timeout_text;
                        adblock_encrypted_fallback: root.adblock_encrypted_fallback;
                        adblock_encrypted_status_text: root.adblock_encrypted_status_text;
                        adblock_encrypted_test_result_text: root.adblock_encrypted_test_result_text;
                        lan_discovery_active: root.lan_discovery_active;
                        lan_discovery_status_text: root.lan_discovery_status_text;
                        lan_discovery_progress_text: root.lan_discovery_progress_text;
                        lan_discovery_interface_rows: root.lan_discovery_interface_rows;
                        lan_discovery_interval_index <=> root.lan_discovery_interval_index;
                        lan_discovery_retention_index <=> root.lan_discovery_retention_index;
                        blacklist_url_text <=> root.blacklist_url_text;
                        threat_firewall_enabled <=> root.threat_firewall_enabled;
                        threat_firewall_status: root.threat_firewall_status;
                        threat_forward_exceptions_text <=> root.threat_forward_exceptions_text;
                        dns_bypass_enabled <=> root.dns_bypass_enabled;
                        dns_bypass_block_doh <=> root.dns_bypass_block_doh;
                        dns_bypass_status: root.dns_bypass_status;
                        dns_bypass_exceptions_text <=> root.dns_bypass_exceptions_text;
                        security_update_index <=> root.security_update_index;
                        geo_country_status: root.geo_country_status;
                        geo_asn_status: root.geo_asn_status;
                        history_index <=> root.history_index;
                        history_sample_count: root.history_sample_count;
                        history_connection_count: root.history_connection_count;
                        history_size_text: root.history_size_text;
                        icon_coverage_value: root.icon_coverage_value;
                        icon_coverage_text: root.icon_coverage_text;
                        prefer_builtin_icons <=> root.prefer_builtin_icons;
                        show_brand_logos <=> root.show_brand_logos;
                        history_hourly_count: root.history_hourly_count;
                        catalog_coverage_text: root.catalog_coverage_text;
                        longterm_stats_text: root.longterm_stats_text;
                        home_location_text <=> root.home_location_text;
                        notify_favorites <=> root.notify_favorites;
                        notify_malware <=> root.notify_malware;
                        notify_blacklist <=> root.notify_blacklist;
                        notify_adblock <=> root.notify_adblock;
                        notify_firewall <=> root.notify_firewall;
                        notify_dns <=> root.notify_dns;
                        notify_protection <=> root.notify_protection;
                        notify_ads_summary <=> root.notify_ads_summary;
                        notify_connection_timeouts <=> root.notify_connection_timeouts;
                        notify_program_changed <=> root.notify_program_changed;
                        notify_firewall_rollback <=> root.notify_firewall_rollback;
                        notify_forwarded_device <=> root.notify_forwarded_device;
                        notify_connection_waiting <=> root.notify_connection_waiting;
                        notify_inbound_blocked <=> root.notify_inbound_blocked;
                        notify_list_update_failed <=> root.notify_list_update_failed;
                        notify_adblock_pause <=> root.notify_adblock_pause;
                        notify_hide_names <=> root.notify_hide_names;
                        sound_alerts <=> root.sound_alerts;
                        capture_enabled <=> root.capture_enabled;
                        selected_interface_text: root.selected_interface_text;
                        capture_status_text: root.capture_status_text;
                        capture_stats_text: root.capture_stats_text;
                        process_aliases_text <=> root.process_aliases_text;
                        runtime_processes_text <=> root.runtime_processes_text;
                        helper_processes_text <=> root.helper_processes_text;
                        flow_collector_enabled <=> root.flow_collector_enabled;
                        flow_collector_port <=> root.flow_collector_port;
                        flow_status_text: root.flow_status_text;
                        flow_stats_text: root.flow_stats_text;
                        flow_recent_text: root.flow_recent_text;
                        scorecard_learn <=> root.scorecard_learn;
                        scorecard_days_index <=> root.scorecard_days_index;
                        scorecard_learning_disclosure: root.scorecard_learning_disclosure;
                        scorecard_tray <=> root.scorecard_tray;
                        scorecard_notify <=> root.scorecard_notify;
                        scorecard_clear_confirm: root.scorecard_clear_confirm;
                        network_graph_overlay_enabled <=> root.network_graph_overlay_enabled;
                        network_graph_notify <=> root.network_graph_notify;
                        blacklist_delete(arg1) => { root.blacklist_delete(arg1); }
                        blacklist_toggle(arg1) => { root.blacklist_toggle(arg1); }
                        threat_firewall_toggled(arg1) => { root.threat_firewall_toggled(arg1); }
                        threat_forward_exceptions_changed(arg1) => { root.threat_forward_exceptions_changed(arg1); }
                        dns_bypass_toggled(arg1) => { root.dns_bypass_toggled(arg1); }
                        dns_bypass_block_doh_toggled(arg1) => { root.dns_bypass_block_doh_toggled(arg1); }
                        dns_bypass_exceptions_changed(arg1) => { root.dns_bypass_exceptions_changed(arg1); }
                        import_blacklist_file() => { root.import_blacklist_file(); }
                        import_blacklist_url() => { root.import_blacklist_url(); }
                        download_geoip() => { root.download_geoip(); }
                        import_geoip_file() => { root.import_geoip_file(); }
                        refresh_ui() => { root.refresh_ui(); }
                        load_recommended_security() => { root.load_recommended_security(); }
                        security_update_selected(arg1) => { root.security_update_selected(arg1); }
                        update_blacklists_now() => { root.update_blacklists_now(); }
                        adblock_save_personal(arg1) => { root.adblock_save_personal(arg1); }
                        adblock_import_personal(arg1) => { root.adblock_import_personal(arg1); }
                        adblock_export_personal(arg1) => { root.adblock_export_personal(arg1); }
                        adblock_download_defaults() => { root.adblock_download_defaults(); }
                        adblock_update_all() => { root.adblock_update_all(); }
                        adblock_import_url() => { root.adblock_import_url(); }
                        adblock_import_file() => { root.adblock_import_file(); }
                        adblock_add_suggested(arg1) => { root.adblock_add_suggested(arg1); }
                        adblock_suggested_group_toggled(arg1) => { root.adblock_suggested_group_toggled(arg1); }
                        adblock_remove_list(arg1) => { root.adblock_remove_list(arg1); }
                        adblock_update_list(arg1) => { root.adblock_update_list(arg1); }
                        adblock_list_toggled(arg1, arg2) => { root.adblock_list_toggled(arg1, arg2); }
                        adblock_update_selected(arg1) => { root.adblock_update_selected(arg1); }
                        adblock_block_answer_selected(arg1) => { root.adblock_block_answer_selected(arg1); }
                        adblock_query_log_selected(arg1) => { root.adblock_query_log_selected(arg1); }
                        adblock_encrypted_dns_selected(arg1) => { root.adblock_encrypted_dns_selected(arg1); }
                        adblock_encrypted_apply_custom() => { root.adblock_encrypted_apply_custom(); }
                        adblock_encrypted_fallback_toggled(arg1) => { root.adblock_encrypted_fallback_toggled(arg1); }
                        adblock_encrypted_test() => { root.adblock_encrypted_test(); }
                        adblock_captive_portal() => { root.adblock_captive_portal(); }
                        catalog_sources_requested() => { root.catalog_sources_requested(); }
                        export_user_catalog() => { root.export_user_catalog(); }
                        import_user_catalog() => { root.import_user_catalog(); }
                        import_catalog_file() => { root.import_catalog_file(); }
                        history_selected(arg1) => { root.history_selected(arg1); }
                        prefer_builtin_icons_changed(arg1) => { root.prefer_builtin_icons_changed(arg1); }
                        show_brand_logos_changed(arg1) => { root.show_brand_logos_changed(arg1); }
                        export_history() => { root.export_history(); }
                        import_history() => { root.import_history(); }
                        clear_history() => { root.clear_history(); }
                        export_csv_report() => { root.export_csv_report(); }
                        export_catalog_report() => { root.export_catalog_report(); }
                        home_location_changed(arg1) => { root.home_location_changed(arg1); }
                        notify_favorites_changed(arg1) => { root.notify_favorites_changed(arg1); }
                        notify_malware_changed(arg1) => { root.notify_malware_changed(arg1); }
                        notify_blacklist_changed(arg1) => { root.notify_blacklist_changed(arg1); }
                        notify_adblock_changed(arg1) => { root.notify_adblock_changed(arg1); }
                        notify_firewall_changed(arg1) => { root.notify_firewall_changed(arg1); }
                        notify_dns_changed(arg1) => { root.notify_dns_changed(arg1); }
                        notify_protection_changed(arg1) => { root.notify_protection_changed(arg1); }
                        notify_ads_summary_changed(arg1) => { root.notify_ads_summary_changed(arg1); }
                        notify_connection_timeouts_changed(arg1) => { root.notify_connection_timeouts_changed(arg1); }
                        notify_program_changed_changed(arg1) => { root.notify_program_changed_changed(arg1); }
                        notify_firewall_rollback_changed(arg1) => { root.notify_firewall_rollback_changed(arg1); }
                        notify_forwarded_device_changed(arg1) => { root.notify_forwarded_device_changed(arg1); }
                        notify_connection_waiting_changed(arg1) => { root.notify_connection_waiting_changed(arg1); }
                        notify_inbound_blocked_changed(arg1) => { root.notify_inbound_blocked_changed(arg1); }
                        notify_list_update_failed_changed(arg1) => { root.notify_list_update_failed_changed(arg1); }
                        notify_adblock_pause_changed(arg1) => { root.notify_adblock_pause_changed(arg1); }
                        notify_hide_names_changed(arg1) => { root.notify_hide_names_changed(arg1); }
                        sound_alerts_changed(arg1) => { root.sound_alerts_changed(arg1); }
                        test_alert_sound() => { root.test_alert_sound(); }
                        capture_enabled_changed(arg1) => { root.capture_enabled_changed(arg1); }
                        process_aliases_changed(arg1) => { root.process_aliases_changed(arg1); }
                        runtime_processes_changed(arg1) => { root.runtime_processes_changed(arg1); }
                        helper_processes_changed(arg1) => { root.helper_processes_changed(arg1); }
                        flow_collector_toggled(arg1) => { root.flow_collector_toggled(arg1); }
                        flow_collector_port_changed(arg1) => { root.flow_collector_port_changed(arg1); }
                        lan_discovery_toggled(arg1) => { root.lan_discovery_toggled(arg1); }
                        lan_discovery_interface_toggled(arg1, arg2) => { root.lan_discovery_interface_toggled(arg1, arg2); }
                        lan_discovery_scan_now() => { root.lan_discovery_scan_now(); }
                        lan_discovery_stop_scan() => { root.lan_discovery_stop_scan(); }
                        lan_discovery_interval_selected(arg1) => { root.lan_discovery_interval_selected(arg1); }
                        lan_discovery_retention_selected(arg1) => { root.lan_discovery_retention_selected(arg1); }
                        lan_discovery_export_devices() => { root.lan_discovery_export_devices(); }
                        lan_discovery_clear_devices() => { root.lan_discovery_clear_devices(); }
                        tray_backend_selected(arg1) => { root.tray_backend_selected(arg1); }
                        scorecard_learn_changed(arg1) => { root.scorecard_learn_changed(arg1); }
                        scorecard_days_selected(arg1) => { root.scorecard_days_selected(arg1); }
                        scorecard_clear_learned() => { root.scorecard_clear_learned(); }
                        scorecard_reset_suggestions() => { root.scorecard_reset_suggestions(); }
                        scorecard_tray_changed(arg1) => { root.scorecard_tray_changed(arg1); }
                        scorecard_notify_changed(arg1) => { root.scorecard_notify_changed(arg1); }
                        network_graph_overlay_toggled(arg1) => { root.network_graph_overlay_toggled(arg1); }
                        network_graph_notify_changed(arg1) => { root.network_graph_notify_changed(arg1); }
                        assistant_review_changed(arg1) => { root.assistant_review_changed(arg1); }
                        assistant_learn_changed(arg1) => { root.assistant_learn_changed(arg1); }
                        assistant_sensitivity_selected(arg1) => { root.assistant_sensitivity_selected(arg1); }
                        assistant_group_toggled(arg1, arg2) => { root.assistant_group_toggled(arg1, arg2); }
                        assistant_unmute_requested(arg1) => { root.assistant_unmute_requested(arg1); }
                        assistant_confirm_pending_mute() => { root.assistant_confirm_pending_mute(); }
                        assistant_cancel_pending_mute() => { root.assistant_cancel_pending_mute(); }
                        assistant_clear_learned() => { root.assistant_clear_learned(); }
                        assistant_restore_dismissed() => { root.assistant_restore_dismissed(); }
                        assistant_reset_data() => { root.assistant_reset_data(); }
                    }
                }
            }


                    }
                }
            Rectangle {
                height: 32px;
                background: ItSpaceTheme.surface;
                HorizontalLayout {
                    padding-left: 8px;
                    padding-right: 12px;
                    spacing: 10px;
                    SelectableText { text: root.status_text; color: ItSpaceTheme.foreground; font-size: 13px; horizontal-stretch: 1; vertical-alignment: center; }
                    Text { text: root.download_text; color: ItSpaceTheme.download; font-size: 13px; font-weight: 700; vertical-alignment: center; }
                    Text { text: root.upload_text; color: ItSpaceTheme.teal; font-size: 13px; font-weight: 700; vertical-alignment: center; }
                }
            }
        }

        if root.interface_dropdown_open: TouchArea {
            x: 0px;
            y: 0px;
            width: root.width;
            height: root.height;
            clicked => { root.interface_dropdown_open = false; }
        }

        if root.interface_dropdown_open: Panel {
            x: max(8px, min(root.width - 346px, root.interface_dropdown_x));
            y: max(38px, min(root.height - 278px, root.interface_dropdown_y + 29px));
            width: 338px;
            height: 268px;
            background: ItSpaceTheme.surface-opaque;
            border-color: ItSpaceTheme.accent.transparentize(0.28);
            clip: true;
            VerticalLayout {
                padding: 10px;
                spacing: 7px;
                HorizontalLayout {
                    height: 25px;
                    spacing: 7px;
                    Text { text: "Monitor interfaces"; color: ItSpaceTheme.foreground; font-size: 12px; font-weight: 700; vertical-alignment: center; horizontal-stretch: 1; }
                    ToolbarButton { text: "All"; clicked => { root.interface_select_all(); } }
                    ToolbarButton { text: "None"; clicked => { root.interface_select_none(); } }
                    ToolbarButton { text: "Done"; clicked => { root.interface_dropdown_open = false; } }
                }
                Text {
                    text: "Select any combination of adapters. Bandwidth history uses the union of selected interfaces.";
                    color: ItSpaceTheme.foreground.transparentize(0.36);
                    font-size: 11px;
                    wrap: word-wrap;
                }
                Rectangle {
                    height: 1px;
                    background: ItSpaceTheme.foreground.transparentize(0.9);
                }
                ListView {
                    vertical-stretch: 1;
                    for row[index] in root.network_rows: Rectangle {
                        height: 39px;
                        border-radius: 6px;
                        background: row.selected ? ItSpaceTheme.accent.transparentize(0.9) : (dropdown_row_touch.has-hover ? ItSpaceTheme.foreground.transparentize(0.96) : transparent);
                        dropdown_row_touch := TouchArea {
                            mouse-cursor: pointer;
                            clicked => { root.interface_row_clicked(index); }
                        }
                        HorizontalLayout {
                            padding-left: 8px;
                            padding-right: 8px;
                            spacing: 8px;
                            Rectangle {
                                width: 17px;
                                background: transparent;
                                Rectangle {
                                    width: 15px;
                                    height: 15px;
                                    x: 1px;
                                    y: (parent.height - self.height) / 2;
                                    border-radius: 4px;
                                    border-width: 1px;
                                    border-color: row.selected ? ItSpaceTheme.accent : ItSpaceTheme.foreground.transparentize(0.65);
                                    background: row.selected ? ItSpaceTheme.accent : transparent;
                                    if row.selected: Rectangle {
                                        width: 7px;
                                        height: 7px;
                                        x: 4px;
                                        y: 4px;
                                        border-radius: 2px;
                                        background: white;
                                    }
                                }
                            }
                            VerticalLayout {
                                horizontal-stretch: 1;
                                spacing: 1px;
                                Rectangle { height: 5px; }
                                Text { text: row.name; color: ItSpaceTheme.foreground; font-size: 12px; font-weight: 700; overflow: elide; }
                                Text { text: row.addresses; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 11px; overflow: elide; }
                            }
                            Text { text: row.rate; color: ItSpaceTheme.download; font-size: 11px; width: 72px; horizontal-alignment: right; vertical-alignment: center; overflow: elide; }
                        }
                    }
                }
                Text {
                    text: "The list stays open while selecting multiple adapters.";
                    color: ItSpaceTheme.foreground.transparentize(0.48);
                    font-size: 10.5px;
                }
            }
        }

        if root.lan_discovery_consent_visible: Rectangle {
            x: 0px;
            y: 0px;
            width: root.width;
            height: root.height;
            background: ItSpaceTheme.background.transparentize(0.18);
            TouchArea {
                width: parent.width;
                height: parent.height;
            }
        }

        if root.lan_discovery_consent_visible: Panel {
            x: max(12px, (root.width - self.width) / 2);
            y: max(36px, (root.height - self.height) / 2);
            width: min(560px, max(300px, root.width - 24px));
            height: 300px;
            border-color: ItSpaceTheme.accent.transparentize(0.2);
            VerticalLayout {
                padding: 16px;
                spacing: 10px;
                Text { text: "Enable active LAN discovery?"; color: ItSpaceTheme.foreground; font-size: 16px; font-weight: 700; }
                Text {
                    text: "Active discovery sends local network probes. Use it only on networks you own or administer. SpaceNetMon refuses public ranges and scans at most one /24-equivalent directly attached private range per interface.";
                    color: ItSpaceTheme.foreground;
                    font-size: 13px;
                    wrap: word-wrap;
                }
                Text {
                    text: "Probes are unprivileged ICMP echo where available without raw sockets, short TCP connects to a few common ports, and SSDP/UPnP M-SEARCH. No privileged daemon is required. Hostnames, MAC addresses, open ports, and SSDP descriptions remain on this computer; offline device rows are retained for the configured period and can be exported or cleared locally.";
                    color: ItSpaceTheme.foreground.transparentize(0.18);
                    font-size: 12px;
                    wrap: word-wrap;
                }
                Rectangle { vertical-stretch: 1; }
                HorizontalLayout {
                    spacing: 8px;
                    AppButton { text: "I administer this network — enable"; clicked => { root.lan_discovery_consent_accepted(); } }
                    AppButton { text: "Cancel"; clicked => { root.lan_discovery_consent_cancelled(); } }
                    Rectangle { horizontal-stretch: 1; }
                }
            }
        }

        if root.assistant_review_visible: Rectangle {
            x: 0px;
            y: 0px;
            width: root.width;
            height: root.height;
            background: transparent;
            TouchArea {
                width: parent.width;
                height: parent.height;
                clicked => { root.assistant_close(); }
            }
        }

        if root.assistant_review_visible: AssistantReviewPanel {
            x: root.width - self.width - 10px;
            y: 52px;
            width: min(560px, max(280px, root.width - 24px));
            height: max(300px, root.height - 82px);
            rows: root.assistant_rows;
            protection_rows: root.assistant_protection_rows;
            protection_title_key: root.assistant_protection_title_key;
            protection_title: root.assistant_protection_title;
            last_review_text: root.assistant_last_review_text;
            status_text: root.assistant_status_text;
            empty_title_text: root.assistant_empty_title_text;
            empty_detail_text: root.assistant_empty_detail_text;
            rerun_enabled: root.assistant_rerun_enabled;
            show_more_visible: root.assistant_show_more_visible;
            show_more_text: root.assistant_show_more_text;
            close_requested => { root.assistant_close(); }
            rerun_requested => { root.assistant_rerun(); }
            show_more_requested => { root.assistant_show_more(); }
            row_toggled(index) => { root.assistant_row_toggled(index); }
            adjust_requested(row, adjust) => { root.assistant_adjust_requested(row, adjust); }
            suggestion_requested(row, option) => { root.assistant_suggestion_requested(row, option); }
            dismiss_requested(row, scope) => { root.assistant_dismiss_requested(row, scope); }
            feedback_requested(row, vote) => { root.assistant_feedback_requested(row, vote); }
            help_requested => { root.assistant_help_requested(); }
            glossary_link_activated(row, link) => { root.assistant_glossary_link_activated(row, link); }
            glossary_row_requested(row) => { root.assistant_glossary_row_requested(row); }
            protection_open_requested(key) => { root.assistant_protection_open(key); }
            glossary_callout_visible: root.assistant_glossary_callout_visible;
            glossary_callout_title: root.assistant_glossary_callout_title;
            glossary_callout_body: root.assistant_glossary_callout_body;
        }

        if root.details_visible: Rectangle {
            x: 0px;
            y: 0px;
            width: root.width;
            height: root.height;
            background: transparent;
            TouchArea {
                width: parent.width;
                height: parent.height;
                clicked => { root.close_details(); }
            }
        }

        if root.details_visible: DetailsPanel {
            x: root.width - self.width - 10px;
            y: 52px;
            width: min(520px, max(260px, root.width - 24px));
            height: max(240px, root.height - 82px);
            details_title: root.details_title;
            details_subtitle: root.details_subtitle;
            stat_left_label: root.details_stat_left_label;
            stat_left_value: root.details_stat_left_value;
            stat_right_label: root.details_stat_right_label;
            stat_right_value: root.details_stat_right_value;
            details_icon: root.details_icon;
            detail_rows: root.detail_rows;
            detail_item_key: root.details_item_key;
            detail_kind: root.details_kind;
            detail_platform: root.details_platform;
            detail_identifiers: root.details_identifiers;
            detail_note <=> root.details_note;
            detail_has_match: root.details_has_match;
            detail_has_overrides: root.details_has_overrides;
            detail_edit_open <=> root.details_edit_open;
            edit_display_name <=> root.details_edit_display_name;
            edit_category <=> root.details_edit_category;
            edit_summary <=> root.details_edit_summary;
            edit_description <=> root.details_edit_description;
            custom_display_name <=> root.details_custom_display_name;
            custom_summary <=> root.details_custom_summary;
            custom_description <=> root.details_custom_description;
            protection_visible: root.details_protection_visible;
            protection_verdict: root.details_protection_verdict;
            score_visible: root.details_score_visible;
            score_decision: root.details_score_decision;
            score_assistant_visible: root.details_score_assistant_visible;
            score_assistant_case_id: root.details_score_assistant_case_id;
            assistant_open_label: root.details_assistant_open_label;
            score_mark_choice_open <=> root.details_score_mark_choice_open;
            score_mark_scope_index <=> root.details_score_mark_scope_index;
            score_mark_expiry_index <=> root.details_score_mark_expiry_index;
            rule_choice_open <=> root.details_rule_choice_open;
            rule_choice_action <=> root.details_rule_choice_action;
            rule_destination_scope_index <=> root.details_rule_destination_scope_index;
            rule_port_scope_index <=> root.details_rule_port_scope_index;
            rule_duration_index <=> root.details_rule_duration_index;
            show_domain_action: root.details_show_domain_action;
            context_kind: root.details_context_kind;
            network_forwarding_available: root.network_device_forwarding_available;
            internet_expanded: root.network_graph_internet_expanded;
            network_device_rule_rows: root.network_device_rule_rows;
            network_edit_open <=> root.network_device_edit_open;
            network_edit_name <=> root.network_device_edit_name;
            network_edit_kind_index <=> root.network_device_edit_kind_index;
            close_details => { root.close_details(); }
            detail_allow => { root.detail_allow(); }
            detail_block => { root.detail_block(); }
            detail_block_domain => { root.detail_block_domain(); }
            detail_create_rule => { root.detail_create_rule(); }
            detail_show_rules => { root.detail_show_rules(); }
            detail_score_fine => { root.detail_score_fine(); }
            detail_score_suspicious => { root.detail_score_suspicious(); }
            detail_score_watch => { root.detail_score_watch(); }
            detail_score_undo => { root.detail_score_undo(); }
            assistant_open_case(case_id) => { root.assistant_open_case(case_id); }
            detail_score_mark_confirm => { root.detail_score_mark_confirm(); }
            detail_score_mark_cancel => { root.detail_score_mark_cancel(); }
            detail_rule_choice_confirm => { root.detail_rule_choice_confirm(); }
            detail_rule_choice_cancel => { root.detail_rule_choice_cancel(); }
            copy_detail_row(text) => { root.copy_detail_text(text); }
            open_detail_link(url) => { root.open_detail_link(url); }
            save_detail_note => { root.save_detail_note(); }
            copy_detail_identifiers => { root.copy_detail_identifiers(); }
            save_detail_overrides => { root.save_detail_overrides(); }
            reset_detail_overrides => { root.reset_detail_overrides(); }
            add_detail_description => { root.add_detail_description(); }
            toggle_detail_edit => { root.toggle_detail_edit(); }
            network_graph_internet_expansion_toggled => { root.network_graph_internet_expansion_toggled(); }
            network_device_save => { root.network_device_save(); }
            network_device_copy_ip => { root.network_device_copy_ip(); }
            network_device_copy_mac => { root.network_device_copy_mac(); }
            network_device_show_connections => { root.network_device_show_connections(); }
            network_device_forwarding_rule => { root.network_device_forwarding_rule(); }
            network_device_quarantine => { root.network_device_quarantine(); }
            network_device_rule_toggled(id, enabled) => { root.network_device_rule_toggled(id, enabled); }
            network_device_rule_edit(id) => { root.network_device_rule_edit(id); }
            network_device_rule_remove(id) => { root.network_device_rule_remove(id); }
            network_device_forget => { root.network_device_forget(); }
        }

        if root.firewall_ask_wizard_open: Rectangle {
            x: 0px;
            y: 0px;
            width: root.width;
            height: root.height;
            background: #00000088;
            TouchArea { }
            Panel {
                x: (root.width - self.width) / 2;
                y: (root.height - self.height) / 2;
                width: 690px;
                height: 566px;
                border-color: ItSpaceTheme.accent.transparentize(0.45);
                VerticalLayout {
                    padding: 18px;
                    spacing: 9px;
                    Text {
                        text: "Enable Ask mode?";
                        color: ItSpaceTheme.foreground;
                        font-size: 19px;
                        font-weight: 800;
                    }
                    Text {
                        text: "Ask mode holds the first packet of a new outbound connection briefly while you decide. A missing answer is never an automatic allow: the connection follows the configured fail-open/fail-closed behavior and timeout.";
                        color: ItSpaceTheme.foreground.transparentize(0.12);
                        font-size: 12.5px;
                        wrap: word-wrap;
                    }
                    Text {
                        text: "Optional reviewed allows from recently seen connections";
                        color: ItSpaceTheme.foreground;
                        font-size: 13px;
                        font-weight: 750;
                    }
                    Text {
                        text: "Nothing is allowed automatically. Tick only the exact narrow rules you want created before Ask mode is enabled. Entries marked destination-only do not have reliable live process identity, so they are intentionally not application-scoped. This wizard never creates broad any-destination or any-port rules; use the normal rule editor if you deliberately need one and confirm that scope there.";
                        color: ItSpaceTheme.foreground.transparentize(0.16);
                        font-size: 12px;
                        wrap: word-wrap;
                    }
                    Rectangle {
                        height: 196px;
                        border-radius: 7px;
                        border-width: 1px;
                        border-color: ItSpaceTheme.foreground.transparentize(0.82);
                        background: ItSpaceTheme.surface.transparentize(0.2);
                        if root.firewall_ask_offer_rows.length == 0: Text {
                            x: 12px;
                            y: 12px;
                            width: parent.width - 24px;
                            text: "No unused recent outbound destinations are available, or matching allow rules already exist.";
                            color: ItSpaceTheme.foreground.transparentize(0.24);
                            font-size: 12px;
                            wrap: word-wrap;
                        }
                        ListView {
                            x: 4px;
                            y: 4px;
                            width: parent.width - 8px;
                            height: parent.height - 8px;
                            for offer[index] in root.firewall_ask_offer_rows: Rectangle {
                                height: 48px;
                                border-radius: 5px;
                                background: offer.selected ? ItSpaceTheme.accent.transparentize(0.78) : transparent;
                                TouchArea {
                                    mouse-cursor: pointer;
                                    clicked => { root.firewall_ask_offer_toggled(index); }
                                }
                                HorizontalLayout {
                                    padding-left: 9px;
                                    padding-right: 9px;
                                    spacing: 8px;
                                    Rectangle {
                                        width: 17px;
                                        height: 17px;
                                        y: (parent.height - self.height) / 2;
                                        border-radius: 4px;
                                        border-width: 1px;
                                        border-color: offer.selected ? ItSpaceTheme.accent : ItSpaceTheme.foreground.transparentize(0.45);
                                        background: offer.selected ? ItSpaceTheme.accent : transparent;
                                        Text {
                                            text: offer.selected ? "✓" : "";
                                            color: #ffffff;
                                            font-size: 12px;
                                            font-weight: 800;
                                            horizontal-alignment: center;
                                            vertical-alignment: center;
                                        }
                                    }
                                    VerticalLayout {
                                        horizontal-stretch: 1;
                                        spacing: 2px;
                                        Text {
                                            text: offer.app + " → " + offer.endpoint;
                                            color: ItSpaceTheme.foreground;
                                            font-size: 12.5px;
                                            font-weight: 700;
                                            overflow: elide;
                                        }
                                        Text {
                                            text: offer.scope + " · " + offer.detail;
                                            color: ItSpaceTheme.foreground.transparentize(0.2);
                                            font-size: 12px;
                                            overflow: elide;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Text {
                        text: "When uncertain, leave offers unticked or choose Cancel. Cancel does not request a mode change: the previously active outbound mode remains in force. Enabling with offers first stores only the ticked narrow Allow rules, then requests Ask mode; if safe apply asks for confirmation, the pending state remains visible in the Firewall tab.";
                        color: ItSpaceTheme.warning-text;
                        font-size: 12px;
                        font-weight: 650;
                        wrap: word-wrap;
                    }
                    Rectangle { vertical-stretch: 1; }
                    HorizontalLayout {
                        height: 34px;
                        spacing: 9px;
                        Rectangle { horizontal-stretch: 1; }
                        ToolbarButton {
                            text: "Cancel";
                            clicked => { root.firewall_ask_wizard_cancelled(); }
                        }
                        ToolbarButton {
                            text: "Enable Ask mode";
                            prominent: true;
                            clicked => { root.firewall_ask_wizard_confirmed(); }
                        }
                    }
                }
            }
        }

        if root.adblock_install_open || root.adblock_uninstall_open: Rectangle {
            x: 0px;
            y: 0px;
            width: root.width;
            height: root.height;
            background: #00000088;
            TouchArea { }
            Panel {
                x: (root.width - self.width) / 2;
                y: (root.height - self.height) / 2;
                width: 620px;
                height: root.adblock_uninstall_open ? 420px : 392px;
                background: ItSpaceTheme.surface-opaque;
                border-color: root.adblock_uninstall_open ? ItSpaceTheme.danger.transparentize(0.35) : ItSpaceTheme.accent.transparentize(0.45);
                VerticalLayout {
                    padding: 18px;
                    spacing: 11px;
                    Text {
                        text: root.adblock_uninstall_open ? root.protection_service_text.dialog_title : "Install the protection service?";
                        color: ItSpaceTheme.foreground;
                        font-size: 19px;
                        font-weight: 800;
                    }
                    Text {
                        text: root.adblock_uninstall_open ? root.protection_service_text.dialog_summary : "Firewall enforcement, DNS adblock, encrypted DNS and TLS inspection are applied by the small privileged spacenetmond service. The service is required before these protection features can be configured or enforced.";
                        color: ItSpaceTheme.foreground.transparentize(0.12);
                        font-size: 13px;
                        wrap: word-wrap;
                    }
                    Text {
                        text: root.adblock_uninstall_open ? root.protection_service_text.dialog_effects : "Installing will:\n• copy spacenetmond to an administrator-owned system location\n• install and start the operating-system service\n• create protected local policy, audit and IPC state\n• start the service automatically after restart";
                        color: ItSpaceTheme.foreground.transparentize(0.18);
                        font-size: 12.5px;
                        wrap: word-wrap;
                    }
                    Text {
                        text: root.adblock_uninstall_open ? root.protection_service_text.dialog_retention : "Installing the service does not change DNS, firewall or network configuration. Those changes happen only when you explicitly enable a protection feature. Uninstall and disable-all remove service-owned state.";
                        color: ItSpaceTheme.warning-text;
                        font-size: 12.5px;
                        wrap: word-wrap;
                    }
                    Rectangle { vertical-stretch: 1; }
                    HorizontalLayout {
                        height: 34px;
                        spacing: 9px;
                        Rectangle { horizontal-stretch: 1; }
                        ToolbarButton {
                            text: root.adblock_uninstall_open ? root.protection_service_text.cancel : "Cancel";
                            clicked => {
                                root.adblock_install_open = false;
                                root.adblock_uninstall_open = false;
                            }
                        }
                        ToolbarButton {
                            text: root.adblock_uninstall_open ? (root.adblock_uninstalling ? root.protection_service_text.action_uninstalling : root.protection_service_text.action_uninstall) : (root.adblock_installing ? "Installing…" : "Install service");
                            prominent: !root.adblock_uninstall_open;
                            destructive: root.adblock_uninstall_open;
                            enabled: root.adblock_uninstall_open ? !root.adblock_uninstalling : (!root.adblock_installing && !root.adblock_uninstalling);
                            clicked => {
                                if root.adblock_uninstall_open {
                                    if !root.adblock_uninstalling {
                                        root.adblock_uninstall_confirmed();
                                    }
                                } else if !root.adblock_installing && !root.adblock_uninstalling {
                                    root.adblock_install_confirmed();
                                }
                            }
                        }
                    }
                }
            }
        }
        }
    }

    export component FirewallPromptWindow inherits Window {
        title: "Space Net Monitor — Connection prompt";
        icon: @image-url("../assets/app-icon/spacenetmon.png");
        preferred-width: 660px;
        preferred-height: 560px;
        min-width: 660px;
        max-width: 660px;
        min-height: 560px;
        max-height: 560px;
        always-on-top: true;
        background: ItSpaceTheme.background;
        in-out property <string> process_text: "";
        in-out property <string> target_text: "";
        in-out property <string> path_text: "";
        in-out property <string> user_text: "";
        in-out property <string> hash_text: "";
        in-out property <string> identity_text: "";
        in-out property <string> detail_text: "";
        in-out property <string> remaining_text: "";
        in-out property <string> queue_text: "";
        in-out property <string> app_catalog_text: "Application catalog: no match";
        in-out property <string> metadata_fallback_text: "";
        in-out property <string> destination_catalog_text: "Destination catalog: no match";
        in-out property <string> geo_text: "Country/ASN: offline data unavailable";
        in-out property <string> threat_text: "Threat lists: no match";
        in-out property <int> duration_index: 0;
        in-out property <int> scope_index: 0;
        in-out property <int> port_scope_index: 0;
        in-out property <int> group_index: 0;
        in-out property <[string]> group_model: ["User rules"];
        in-out property <bool> details_open: false;
        callback decide(bool);
        callback close_requested();
        forward-focus: prompt_scope;

        prompt_scope := FocusScope {
            width: 0px;
            height: 0px;
            init => { self.focus(); }
            key-pressed(event) => {
                if event.text == Key.Escape {
                    root.close_requested();
                    return accept;
                }
                reject
            }
        }

        Rectangle {
            width: parent.width;
            height: parent.height;
            background: ItSpaceTheme.background;
            VerticalLayout {
                padding: 16px;
                spacing: 8px;
                HorizontalLayout {
                    height: 29px;
                    spacing: 8px;
                    Text {
                        horizontal-stretch: 1;
                        text: "Allow this outbound connection?";
                        color: ItSpaceTheme.foreground;
                        font-size: 19px;
                        font-weight: 700;
                        vertical-alignment: center;
                    }
                    AppButton {
                        width: 76px;
                        text: root.details_open ? "Less" : "Details";
                        clicked => { root.details_open = !root.details_open; }
                    }
                }
                Text {
                    height: 38px;
                    text: root.process_text + " → " + root.target_text;
                    color: ItSpaceTheme.foreground;
                    font-size: 15px;
                    font-weight: 600;
                    wrap: word-wrap;
                }
                Rectangle {
                    height: root.details_open ? (root.metadata_fallback_text == "" ? 176px : 206px) : (root.metadata_fallback_text == "" ? 128px : 158px);
                    border-radius: 7px;
                    background: ItSpaceTheme.surface;
                    VerticalLayout {
                        padding: 9px;
                        spacing: 4px;
                        Text { text: "Program: " + root.path_text; color: ItSpaceTheme.foreground.transparentize(0.16); font-size: 12px; overflow: elide; }
                        Text { text: "Identity: " + root.identity_text + " · User: " + root.user_text; color: ItSpaceTheme.foreground.transparentize(0.28); font-size: 12px; overflow: elide; }
                        Text { text: "SHA-256: " + root.hash_text; color: ItSpaceTheme.foreground.transparentize(0.34); font-size: 12px; overflow: elide; }
                        Text { text: root.detail_text; color: ItSpaceTheme.warning-text; font-size: 12px; wrap: word-wrap; }
                        Text { text: root.app_catalog_text; color: ItSpaceTheme.foreground.transparentize(0.12); font-size: 12px; overflow: elide; }
                        if root.metadata_fallback_text != "": Text { text: root.metadata_fallback_text; color: ItSpaceTheme.warning-text; font-size: 12px; wrap: word-wrap; }
                        Text { text: root.destination_catalog_text; color: ItSpaceTheme.foreground.transparentize(0.12); font-size: 12px; overflow: elide; }
                        if root.details_open: Text { text: root.geo_text + " · " + root.threat_text; color: root.threat_text == "Threat lists: no match" ? ItSpaceTheme.foreground.transparentize(0.25) : #ff6b78; font-size: 12px; wrap: word-wrap; }
                    }
                }
                HorizontalLayout {
                    height: 29px;
                    spacing: 7px;
                    Text { width: 58px; text: "Duration"; color: ItSpaceTheme.foreground.transparentize(0.22); font-size: 12px; vertical-alignment: center; }
                    AppComboBox {
                        horizontal-stretch: 1;
                        model: ["Once", "Until app exits", "5 minutes", "1 hour", "Until reboot", "Forever"];
                        current-index <=> root.duration_index;
                    }
                    Text { width: 38px; text: "Scope"; color: ItSpaceTheme.foreground.transparentize(0.22); font-size: 12px; vertical-alignment: center; }
                    AppComboBox {
                        horizontal-stretch: 1;
                        model: ["This host", "Whole domain", "This IP", "Any destination"];
                        current-index <=> root.scope_index;
                    }
                }
                HorizontalLayout {
                    height: 29px;
                    spacing: 7px;
                    Text { width: 58px; text: "Port"; color: ItSpaceTheme.foreground.transparentize(0.22); font-size: 12px; vertical-alignment: center; }
                    AppComboBox {
                        horizontal-stretch: 1;
                        model: ["This port", "Any port"];
                        current-index <=> root.port_scope_index;
                    }
                    Text { width: 38px; text: "Group"; color: ItSpaceTheme.foreground.transparentize(0.22); font-size: 12px; vertical-alignment: center; }
                    AppComboBox {
                        horizontal-stretch: 1;
                        model: root.group_model;
                        current-index <=> root.group_index;
                    }
                }
                Text {
                    height: 42px;
                    text: "No answer is the safe answer: when the timer expires this held packet is blocked. Hostname/domain scope requires DNS correlation; current NFQUEUE packets normally expose only the destination IP, so those choices are enforced no broader than the observed destination until correlation is available.";
                    color: ItSpaceTheme.foreground.transparentize(0.38);
                    font-size: 10.8px;
                    wrap: word-wrap;
                }
                Rectangle { vertical-stretch: 1; }
                HorizontalLayout {
                    height: 36px;
                    spacing: 10px;
                    cross-axis-alignment: center;
                    Text {
                        horizontal-stretch: 1;
                        text: "Timeout: " + root.remaining_text + " · " + root.queue_text + " · Esc denies once";
                        color: ItSpaceTheme.foreground.transparentize(0.38);
                        font-size: 12px;
                        vertical-alignment: center;
                    }
                    AppButton {
                        width: 108px;
                        text: "Deny";
                        clicked => { root.decide(false); }
                    }
                    AppButton {
                        width: 108px;
                        text: "Allow";
                        clicked => { root.decide(true); }
                    }
                }
            }
        }
    }

    export component TrayPanel inherits Window {
        title: "Space Net Monitor — Activity";
        icon: @image-url("../assets/app-icon/spacenetmon.png");
        preferred-width: 430px;
        preferred-height: 640px;
        min-width: 430px;
        max-width: 430px;
        min-height: 640px;
        max-height: 640px;
        always-on-top: true;
        no-frame: true;
        background: ItSpaceTheme.background;
        callback close_requested();
        callback focus_lost();
        in-out property <image> chart_image;
        in-out property <string> bandwidth_text: "▼ 0 B/s   ▲ 0 B/s";
        in-out property <string> download_rate_text: "0 B/s";
        in-out property <string> upload_rate_text: "0 B/s";
        in-out property <string> status_text: "";
        in-out property <string> insight_connections: "0";
        in-out property <string> insight_threats: "0";
        in-out property <string> insight_volume: "0 B";
        in-out property <string> protection_detail_text: "Protection status unavailable";
        in-out property <string> protection_pending_text: "";
        in-out property <bool> scorecard_review_visible: false;
        in-out property <string> scorecard_review_text: "Review: 0";
        in-out property <bool> protection_adblock_enabled: false;
        in-out property <bool> protection_firewall_enabled: false;
        in-out property <[string]> protection_block_rows: [];
        in-out property <bool> dark_theme: true;
        in-out property <[SimpleRow]> top_rows: [];
        in-out property <[EventRow]> event_rows: [];
        in-out property <float> open_progress: 0;
        forward-focus: esc_scope;
        callback open_main();
        callback quit_app();
        callback protection_adblock_toggled(bool);
        callback protection_firewall_toggled(bool);

        animate open_progress { duration: 260ms; easing: cubic-bezier(0.22, 1, 0.36, 1); }

        public function apply_theme() {
            Palette.color-scheme = root.dark_theme ? ColorScheme.dark : ColorScheme.light;
        }

        public function grab_focus() {
            esc_scope.focus();
        }

        // Popover opening: the panel content fades in while sliding up slightly,
        // so activating the tray feels like a quick overlay rather than a plain
        // window appearing.
        esc_scope := FocusScope {
            width: 0px;
            height: 0px;
            init => {
                self.focus();
            }
            key-pressed(event) => {
                if event.text == Key.Escape {
                    root.close_requested();
                    return accept;
                }
                reject
            }
            focus-lost(reason) => {
                if reason == FocusReason.window-activation {
                    root.focus_lost();
                }
            }
        }

        content_frame := Rectangle {
            width: parent.width;
            height: parent.height;
            x: 0;
            y: (1.0 - root.open_progress) * 22px;
            opacity: 0.25 + root.open_progress * 0.75;
            background: ItSpaceTheme.background;

        VerticalLayout {
            padding: 10px;
            padding-bottom: 48px;
            spacing: 7px;

            HorizontalLayout {
                height: 38px;
                spacing: 10px;
                Rectangle {
                    width: 36px;
                    height: 36px;
                    border-radius: 10px;
                    clip: true;
                    background: ItSpaceTheme.background;
                    border-width: 1px;
                    border-color: ItSpaceTheme.download.transparentize(0.45);
                    Image {
                        source: @image-url("../assets/app-icon/spacenetmon.png");
                        width: parent.width;
                        height: parent.height;
                        image-fit: fill;
                    }
                }
                VerticalLayout {
                    horizontal-stretch: 1;
                    spacing: 2px;
                    Rectangle { height: 2px; }
                    Text { text: "Network activity"; color: ItSpaceTheme.foreground; font-size: 17px; font-weight: 700; }
                    Text { text: root.status_text; color: ItSpaceTheme.foreground.transparentize(0.4); font-size: 12px; overflow: elide; }
                }
            }

            HorizontalLayout {
                height: 58px;
                spacing: 8px;
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 11px;
                    background: ItSpaceTheme.download.transparentize(0.88);
                    VerticalLayout {
                        padding: 8px;
                        spacing: 1px;
                        HorizontalLayout {
                            spacing: 4px;
                            Rectangle { horizontal-stretch: 1; }
                            Text { text: "▼"; color: ItSpaceTheme.download; font-size: 12.5px; }
                            Text { text: "DOWNLOAD"; color: ItSpaceTheme.download; font-size: 12px; font-weight: 700; }
                            Rectangle { horizontal-stretch: 1; }
                        }
                        Text { text: root.download_rate_text; color: ItSpaceTheme.download; font-size: 19px; font-weight: 700; horizontal-alignment: center; overflow: elide; }
                    }
                }
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 11px;
                    background: ItSpaceTheme.teal.transparentize(0.88);
                    VerticalLayout {
                        padding: 8px;
                        spacing: 1px;
                        HorizontalLayout {
                            spacing: 4px;
                            Rectangle { horizontal-stretch: 1; }
                            Text { text: "▲"; color: ItSpaceTheme.teal; font-size: 12.5px; }
                            Text { text: "UPLOAD"; color: ItSpaceTheme.teal; font-size: 12px; font-weight: 700; }
                            Rectangle { horizontal-stretch: 1; }
                        }
                        Text { text: root.upload_rate_text; color: ItSpaceTheme.teal; font-size: 19px; font-weight: 700; horizontal-alignment: center; overflow: elide; }
                    }
                }
            }

            HorizontalLayout {
                height: 46px;
                spacing: 8px;
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 10px;
                    background: ItSpaceTheme.surface;
                    border-width: 1px;
                    border-color: ItSpaceTheme.control-border;
                    VerticalLayout {
                        padding: 6px;
                        spacing: 1px;
                        Text { text: root.insight_connections; color: ItSpaceTheme.download; font-size: 15px; font-weight: 700; horizontal-alignment: center; }
                        Text { text: "connections"; color: ItSpaceTheme.download.transparentize(0.28); font-size: 11.5px; font-weight: 700; horizontal-alignment: center; }
                    }
                }
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 10px;
                    background: ItSpaceTheme.surface;
                    border-width: 1px;
                    border-color: ItSpaceTheme.control-border;
                    VerticalLayout {
                        padding: 6px;
                        spacing: 1px;
                        Text { text: root.insight_threats; color: root.insight_threats == "0" ? ItSpaceTheme.teal : #f2555a; font-size: 15px; font-weight: 700; horizontal-alignment: center; }
                        Text { text: "threat matches"; color: root.insight_threats == "0" ? ItSpaceTheme.teal.transparentize(0.28) : #f2555a.transparentize(0.28); font-size: 11.5px; font-weight: 700; horizontal-alignment: center; }
                    }
                }
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 10px;
                    background: ItSpaceTheme.surface;
                    border-width: 1px;
                    border-color: ItSpaceTheme.control-border;
                    VerticalLayout {
                        padding: 6px;
                        spacing: 1px;
                        Text { text: root.insight_volume; color: ItSpaceTheme.primary; font-size: 14px; font-weight: 700; horizontal-alignment: center; overflow: elide; }
                        Text { text: "long-term volume"; color: ItSpaceTheme.primary.transparentize(0.28); font-size: 11.5px; font-weight: 700; horizontal-alignment: center; }
                    }
                }
            }

            Panel {
                height: 124px;
                VerticalLayout {
                    padding: 8px;
                    spacing: 2px;
                    HorizontalLayout {
                        height: 24px;
                        spacing: 8px;
                        cross-axis-alignment: center;
                        Text { horizontal-stretch: 1; text: "Protection"; color: ItSpaceTheme.foreground; font-size: 12.5px; font-weight: 700; vertical-alignment: center; }
                        CheckBox { width: 76px; text: "Adblock"; checked: root.protection_adblock_enabled; toggled => { root.protection_adblock_toggled(self.checked); } }
                        CheckBox { width: 76px; text: "Firewall"; checked: root.protection_firewall_enabled; toggled => { root.protection_firewall_toggled(self.checked); } }
                        Text { text: root.protection_pending_text; color: root.protection_pending_text == "" ? ItSpaceTheme.foreground.transparentize(0.4) : #f2555a; font-size: 12px; font-weight: 700; vertical-alignment: center; }
                    }
                    Text { height: 16px; text: root.protection_detail_text; color: ItSpaceTheme.foreground.transparentize(0.24); font-size: 12px; overflow: elide; }
                    if root.scorecard_review_visible: HorizontalLayout {
                        height: 16px;
                        spacing: 5px;
                        Text { text: "◆"; color: ItSpaceTheme.warning-text; font-size: 11.5px; font-weight: 800; vertical-alignment: center; }
                        Text { text: root.scorecard_review_text; color: ItSpaceTheme.foreground; font-size: 12px; font-weight: 700; vertical-alignment: center; overflow: elide; }
                        Text { text: "scorecard advice"; color: ItSpaceTheme.foreground.transparentize(0.42); font-size: 11px; vertical-alignment: center; }
                        Rectangle { horizontal-stretch: 1; }
                    }
                    ScrollView {
                        vertical-stretch: 1;
                        VerticalLayout {
                            spacing: 0px;
                            for row in root.protection_block_rows: Text {
                                height: 11px;
                                text: row;
                                color: #f2555a.transparentize(0.08);
                                font-size: 11px;
                                overflow: elide;
                            }
                            if root.protection_block_rows.length == 0: Text {
                                height: 11px;
                                text: "No blocked DNS/firewall entries recorded yet.";
                                color: ItSpaceTheme.foreground.transparentize(0.46);
                                font-size: 11.5px;
                                overflow: elide;
                            }
                        }
                    }
                }
            }

            Panel {
                height: 110px;
                VerticalLayout {
                    padding: 10px;
                    spacing: 6px;
                    Text { text: "Traffic"; color: ItSpaceTheme.foreground; font-size: 12.5px; font-weight: 700; }
                    Rectangle {
                        vertical-stretch: 1;
                        border-radius: 8px;
                        clip: true;
                        background: ItSpaceTheme.background.transparentize(0.35);
                        Image { source: root.chart_image; width: parent.width; height: parent.height; image-fit: fill; }
                    }
                }
            }

            Panel {
                vertical-stretch: 1;
                VerticalLayout {
                    padding: 10px;
                    spacing: 4px;
                    HorizontalLayout {
                        height: 20px;
                        Text { text: "Most active applications"; color: ItSpaceTheme.foreground; font-size: 12.5px; font-weight: 700; vertical-alignment: center; }
                        Rectangle { horizontal-stretch: 1; }
                        Text { text: "connections"; color: ItSpaceTheme.download.transparentize(0.25); font-size: 12px; font-weight: 700; vertical-alignment: center; }
                    }
                    for row in root.top_rows: VerticalLayout {
                        height: 29px;
                        spacing: 1px;
                        HorizontalLayout {
                            height: 20px;
                            spacing: 8px;
                            Text { text: row.name; color: ItSpaceTheme.foreground; font-size: 12.5px; horizontal-stretch: 1; vertical-alignment: center; overflow: elide; }
                            Text { text: row.count; color: ItSpaceTheme.download; font-size: 12.5px; font-weight: 700; horizontal-alignment: right; vertical-alignment: center; }
                        }
                        Rectangle {
                            height: 5px;
                            border-radius: 2.5px;
                            background: ItSpaceTheme.foreground.transparentize(0.92);
                            Rectangle {
                                width: max(3px, parent.width * min(1.0, row.ratio));
                                height: 5px;
                                border-radius: 2.5px;
                                background: @linear-gradient(90deg, ItSpaceTheme.download 0%, ItSpaceTheme.teal 100%);
                            }
                        }
                    }
                    if root.top_rows.length == 0: Text {
                        text: "No active applications yet.";
                        color: ItSpaceTheme.foreground.transparentize(0.42);
                        font-size: 12px;
                    }
                }
            }

            Panel {
                height: 84px;
                VerticalLayout {
                    padding: 8px;
                    spacing: 2px;
                    Text { text: "Recent events"; color: ItSpaceTheme.foreground; font-size: 12.5px; font-weight: 700; }
                    for row in root.event_rows: Text {
                        text: row.time + "  " + row.text;
                        color: row.kind == "connection" ? ItSpaceTheme.download.transparentize(0.08) : (row.kind == "alert" || row.kind == "security" || row.kind == "blacklist" ? #f2555a.transparentize(0.05) : ItSpaceTheme.foreground.transparentize(0.18));
                        font-size: 12px;
                        overflow: elide;
                    }
                    if root.event_rows.length == 0: Text {
                        text: "No alerts or lifecycle events yet.";
                        color: ItSpaceTheme.foreground.transparentize(0.42);
                        font-size: 12px;
                    }
                }
            }

        }

        Rectangle {
            x: 0px;
            y: parent.height - 40px;
            width: parent.width;
            height: 40px;
            background: ItSpaceTheme.background;
            HorizontalLayout {
                padding-left: 10px;
                padding-right: 10px;
                padding-bottom: 6px;
                spacing: 8px;
                Rectangle { horizontal-stretch: 1; }
                ToolbarButton { text: "Open monitor"; prominent: true; clicked => { root.open_main(); } }
                ToolbarButton { text: "Quit"; clicked => { root.quit_app(); } }
            }
        }
        }
    }


    component TrayMenuRow inherits Rectangle {
        in property <string> title;
        in property <string> detail: "";
        in property <bool> danger: false;
        in property <bool> checked: false;
        in property <bool> enabled: true;
        callback clicked();
        height: 28px;
        border-radius: 8px;
        opacity: root.enabled ? 1.0 : 0.58;
        background: root.enabled && touch.has-hover ? (root.danger ? #f2555a.transparentize(0.82) : ItSpaceTheme.accent.transparentize(0.84)) : transparent;
        touch := TouchArea {
            mouse-cursor: root.enabled ? pointer : default;
            clicked => { if root.enabled { root.clicked(); } }
        }
        HorizontalLayout {
            padding-left: 12px;
            padding-right: 10px;
            spacing: 7px;
            Text {
                text: root.checked ? "✓" : "";
                width: 15px;
                color: ItSpaceTheme.teal;
                font-size: 12.5px;
                font-weight: 700;
                vertical-alignment: center;
            }
            Text {
                text: root.title;
                horizontal-stretch: 1;
                color: root.danger ? (touch.has-hover ? #ff7b80 : #f2555a) : ItSpaceTheme.foreground;
                font-size: 12.5px;
                font-weight: 600;
                vertical-alignment: center;
                overflow: elide;
            }
            if root.detail != "": Text {
                text: root.detail;
                color: root.danger ? #f2555a.transparentize(0.24) : ItSpaceTheme.foreground.transparentize(0.38);
                font-size: 12px;
                vertical-alignment: center;
                overflow: elide;
            }
        }
    }

    component TrayMenuSeparator inherits Rectangle {
        height: 9px;
        Rectangle {
            x: 9px;
            y: 4px;
            width: parent.width - 18px;
            height: 1px;
            background: ItSpaceTheme.foreground.transparentize(0.88);
        }
    }

    export component TrayMenu inherits Window {
        title: "Space Net Monitor Tray Menu";
        preferred-width: 292px;
        preferred-height: root.scorecard_review_visible ? 544px : 515px;
        min-width: 292px;
        max-width: 292px;
        min-height: root.scorecard_review_visible ? 544px : 515px;
        max-height: root.scorecard_review_visible ? 544px : 515px;
        always-on-top: true;
        no-frame: true;
        background: transparent;
        forward-focus: esc_scope;
        callback close_requested();
        callback focus_lost();
        callback open_main();
        callback open_adblock_tab();
        callback open_firewall_tab();
        callback open_scorecard_tab();
        callback toggle_adblock();
        callback pause_adblock();
        callback update_lists();
        callback toggle_firewall();
        callback cycle_firewall_mode();
        callback cycle_input_policy();
        callback review_pending();
        callback toggle_encrypted_dns();
        callback quit_app();
        callback quit_stop_protection();
        in-out property <bool> dark_theme: true;
        in-out property <string> protection_title: "Space Net Monitor";
        in-out property <string> adblock_state: "Adblock";
        in-out property <string> adblock_detail: "";
        in-out property <string> pause_title: "Pause Adblock";
        in-out property <string> firewall_state: "Firewall";
        in-out property <string> firewall_detail: "";
        in-out property <string> firewall_mode_detail: "";
        in-out property <string> input_policy_detail: "";
        in-out property <string> pending_detail: "";
        in-out property <string> encrypted_dns_state: "Encrypted DNS";
        in-out property <string> encrypted_dns_detail: "";
        in-out property <bool> scorecard_review_visible: false;
        in-out property <string> scorecard_review_text: "Review: 0";

        public function apply_theme() {
            Palette.color-scheme = root.dark_theme ? ColorScheme.dark : ColorScheme.light;
        }

        public function grab_focus() {
            esc_scope.focus();
        }

        esc_scope := FocusScope {
            width: 0px;
            height: 0px;
            init => { self.focus(); }
            key-pressed(event) => {
                if event.text == Key.Escape {
                    root.close_requested();
                    return accept;
                }
                reject
            }
            focus-lost(reason) => {
                if reason == FocusReason.window-activation {
                    root.focus_lost();
                }
            }
        }

        Rectangle {
            width: parent.width;
            height: parent.height;
            border-radius: 11px;
            background: ItSpaceTheme.surface-opaque;
            border-width: 1px;
            border-color: ItSpaceTheme.foreground.transparentize(0.74);
            drop-shadow-blur: 16px;
            drop-shadow-color: #00000066;
            drop-shadow-offset-y: 4px;
            clip: true;
            VerticalLayout {
                padding: 8px;
                spacing: 1px;
                Rectangle {
                    height: 31px;
                    HorizontalLayout {
                        padding-left: 12px;
                        padding-right: 10px;
                        Text {
                            text: root.protection_title;
                            color: ItSpaceTheme.primary;
                            font-size: 12px;
                            font-weight: 800;
                            vertical-alignment: center;
                            overflow: elide;
                        }
                    }
                }
                TrayMenuRow { title: "Open Space Net Monitor"; clicked => { root.open_main(); } }
                TrayMenuSeparator {}
                TrayMenuRow { title: root.adblock_state; detail: root.adblock_detail; clicked => { root.toggle_adblock(); } }
                TrayMenuRow { title: root.pause_title; detail: "5 min"; clicked => { root.pause_adblock(); } }
                TrayMenuRow { title: "Update lists now"; clicked => { root.update_lists(); } }
                TrayMenuSeparator {}
                TrayMenuRow { title: root.firewall_state; detail: root.firewall_detail; clicked => { root.toggle_firewall(); } }
                TrayMenuRow { title: "Firewall mode"; detail: root.firewall_mode_detail; clicked => { root.cycle_firewall_mode(); } }
                TrayMenuRow { title: "Inbound policy"; detail: root.input_policy_detail; clicked => { root.cycle_input_policy(); } }
                TrayMenuRow { title: "Pending connections"; detail: root.pending_detail; clicked => { root.review_pending(); } }
                TrayMenuSeparator {}
                TrayMenuRow { title: root.encrypted_dns_state; detail: root.encrypted_dns_detail; clicked => { root.toggle_encrypted_dns(); } }
                if root.scorecard_review_visible: TrayMenuRow { title: root.scorecard_review_text; enabled: false; clicked => { } }
                TrayMenuRow { title: "Open Adblock tab"; clicked => { root.open_adblock_tab(); } }
                TrayMenuRow { title: "Open Firewall tab"; clicked => { root.open_firewall_tab(); } }
                TrayMenuRow { title: "Open Scorecard tab"; clicked => { root.open_scorecard_tab(); } }
                TrayMenuSeparator {}
                TrayMenuRow { title: "Quit (protection keeps running)"; clicked => { root.quit_app(); } }
                TrayMenuRow { title: "Quit and stop protection"; danger: true; clicked => { root.quit_stop_protection(); } }
            }
        }
    }

    export component SpaceTray inherits SystemTrayIcon {
        in-out property <bool> tray_visible: true;
        visible: root.tray_visible;
        in-out property <image> tray_icon: @image-url("../assets/tray.png");
        in-out property <string> tray_title: "";
        in-out property <string> status_rate: "No traffic";
        in-out property <string> status_connections: "0 connections";
        in-out property <string> status_top: "No active apps";
        icon: root.tray_icon;
        title: root.tray_title;
        tooltip: "Space Net Monitor\n" + root.status_rate + "\n" + root.status_connections;
        callback tray_clicked();
        callback show_window();
        callback show_panel();
        callback quit_app();
        clicked => { root.tray_clicked(); }
        Menu {
            MenuItem { title: "Quit Space Net Monitor"; activated => { root.quit_app(); } }
        }

    }
}
