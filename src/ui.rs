slint::slint! {
    #[edition = "1.19"]
    import { Button, LineEdit, ComboBox, CheckBox, TabWidget, ListView, Palette, ScrollView } from "std-widgets.slint";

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
    }

    export struct AppRow {
        app: string,
        conns: string,
        dests: string,
        ports: string,
        selected: bool,
        icon: image,
    }

    export struct FavoriteRow {
        id: int,
        kind: string,
        value: string,
        note: string,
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
        selected: bool,
    }

    export struct DetailRow {
        is_section: bool,
        label: string,
        value: string,
        lines: int,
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

    component RowText inherits Text {
        font-size: 12px;
        color: Palette.foreground;
        vertical-alignment: center;
    }

    component HeaderText inherits Text {
        font-size: 11px;
        font-weight: 700;
        color: Palette.foreground;
        vertical-alignment: center;
    }

    component Panel inherits Rectangle {
        background: Palette.alternate-background;
        border-radius: 10px;
        border-width: 1px;
        border-color: Palette.foreground.transparentize(0.88);
    }

    component LegendDot inherits Rectangle {
        in property <color> dot_color;
        width: 8px;
        background: transparent;
        Rectangle {
            width: 8px;
            height: 8px;
            x: 0px;
            y: (parent.height - self.height) / 2;
            border-radius: 4px;
            background: root.dot_color;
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
            Text { text: root.title; color: Palette.foreground.transparentize(0.34); font-size: 10px; font-weight: 700; }
            Text { text: root.value; color: Palette.foreground; font-size: 21px; font-weight: 700; }
            Text { text: root.explanation; color: Palette.foreground.transparentize(0.42); font-size: 9px; wrap: word-wrap; overflow: elide; }
        }
    }

    component DetailsPanel inherits Panel {
        in property <string> details_title;
        in property <string> details_subtitle;
        in property <string> stat_left_label;
        in property <string> stat_left_value;
        in property <string> stat_right_label;
        in property <string> stat_right_value;
        in property <image> details_icon;
        in property <[DetailRow]> detail_rows;
        callback close_details();
        clip: true;

        VerticalLayout {
            padding: 12px;
            spacing: 9px;

            HorizontalLayout {
                height: 43px;
                spacing: 7px;
                Rectangle {
                    width: 39px;
                    background: transparent;
                    Image {
                        source: root.details_icon;
                        width: 34px;
                        height: 34px;
                        x: (parent.width - self.width) / 2;
                        y: (parent.height - self.height) / 2;
                    }
                }
                VerticalLayout {
                    horizontal-stretch: 1;
                    spacing: 2px;
                    Rectangle { height: 3px; }
                    Text {
                        text: root.details_title;
                        color: Palette.foreground;
                        font-size: 16px;
                        font-weight: 700;
                        width: 190px;
                        overflow: elide;
                    }
                    Text {
                        text: root.details_subtitle;
                        color: Palette.foreground.transparentize(0.35);
                        font-size: 10px;
                        width: 190px;
                        overflow: elide;
                    }
                }
                Rectangle {
                    width: 27px;
                    height: 27px;
                    border-radius: 13.5px;
                    background: close_touch.has-hover ? Palette.foreground.transparentize(0.91) : transparent;
                    border-width: close_touch.has-hover ? 1px : 0px;
                    border-color: Palette.foreground.transparentize(0.84);
                    close_touch := TouchArea {
                        mouse-cursor: pointer;
                        clicked => { root.close_details(); }
                        Text {
                            text: "✕";
                            width: parent.width;
                            height: parent.height;
                            horizontal-alignment: center;
                            vertical-alignment: center;
                            color: close_touch.has-hover ? Palette.foreground : Palette.foreground.transparentize(0.38);
                            font-size: 13px;
                            font-weight: 700;
                        }
                    }
                }
            }

            HorizontalLayout {
                height: 50px;
                spacing: 8px;
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 10px;
                    background: Palette.accent-background.transparentize(0.84);
                    VerticalLayout {
                        padding: 7px;
                        spacing: 1px;
                        Text {
                            text: root.stat_left_label;
                            color: Palette.foreground.transparentize(0.32);
                            font-size: 9px;
                            horizontal-alignment: center;
                        }
                        Text {
                            text: root.stat_left_value;
                            color: Palette.foreground;
                            font-size: 13px;
                            font-weight: 700;
                            horizontal-alignment: center;
                            overflow: elide;
                        }
                    }
                }
                Rectangle {
                    horizontal-stretch: 1;
                    border-radius: 10px;
                    background: Palette.selection-background.transparentize(0.72);
                    VerticalLayout {
                        padding: 7px;
                        spacing: 1px;
                        Text {
                            text: root.stat_right_label;
                            color: Palette.foreground.transparentize(0.32);
                            font-size: 9px;
                            horizontal-alignment: center;
                        }
                        Text {
                            text: root.stat_right_value;
                            color: Palette.foreground;
                            font-size: 13px;
                            font-weight: 700;
                            horizontal-alignment: center;
                            overflow: elide;
                        }
                    }
                }
            }

            Rectangle {
                height: 1px;
                background: Palette.foreground.transparentize(0.88);
            }

            ScrollView {
                vertical-stretch: 1;
                VerticalLayout {
                    spacing: 0px;
                    for row in root.detail_rows: Rectangle {
                        height: row.is_section ? 31px : (20px + row.lines * 14px);
                        background: transparent;
                        if row.is_section: HorizontalLayout {
                            padding-top: 9px;
                            spacing: 7px;
                            Text {
                                text: row.label;
                                color: Palette.foreground.transparentize(0.36);
                                font-size: 10px;
                                font-weight: 700;
                                vertical-alignment: center;
                            }
                            Rectangle {
                                horizontal-stretch: 1;
                                height: 1px;
                                y: 15px;
                                background: Palette.foreground.transparentize(0.9);
                            }
                        }
                        if !row.is_section: HorizontalLayout {
                            padding-left: 3px;
                            padding-right: 2px;
                            spacing: 8px;
                            Text {
                                text: row.label;
                                width: 84px;
                                color: Palette.foreground.transparentize(0.38);
                                font-size: 10px;
                                vertical-alignment: top;
                            }
                            Text {
                                text: row.value;
                                horizontal-stretch: 1;
                                color: Palette.foreground;
                                font-size: 11px;
                                wrap: word-wrap;
                                vertical-alignment: top;
                            }
                        }
                    }
                }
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
            Text { text: root.title; font-size: 12px; font-weight: 700; color: Palette.foreground; }
            Rectangle { height: 1px; background: Palette.foreground.transparentize(0.86); }
            ListView {
                vertical-stretch: 1;
                for row[i] in root.rows: Rectangle {
                    height: 25px;
                    border-radius: 5px;
                    background: row.selected ? Palette.accent-background.transparentize(0.74) : transparent;
                    ContextMenuArea {
                        Menu {
                            MenuItem { title: "Open in Connections"; activated => { root.row_action(i, root.kind, "connections"); } }
                            MenuItem { title: "Open in Apps"; activated => { root.row_action(i, root.kind, "apps"); } }
                        }
                        Rectangle {
                            background: transparent;
                            TouchArea {
                                clicked => { root.row_clicked(i, root.kind); }
                            }
                            HorizontalLayout {
                                padding-left: 5px;
                                padding-right: 5px;
                                spacing: 8px;
                                RowText { text: row.name; horizontal-stretch: 1; }
                                RowText { text: row.count; width: 52px; horizontal-alignment: right; }
                            }
                        }
                    }
                }
            }
        }
    }

    component ToolbarButton inherits Rectangle {
        in property <string> text;
        in property <bool> prominent: false;
        callback clicked();
        border-radius: 8px;
        background: root.prominent ? Palette.accent-background.transparentize(0.78) : touch.has-hover ? Palette.foreground.transparentize(0.93) : Palette.alternate-background.transparentize(0.28);
        border-width: 1px;
        border-color: root.prominent ? Palette.accent-background.transparentize(0.45) : Palette.foreground.transparentize(0.9);
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.clicked(); }
        }
        HorizontalLayout {
            padding-left: 11px;
            padding-right: 11px;
            Text {
                text: root.text;
                color: root.prominent ? Palette.accent-background : Palette.foreground;
                font-size: 11px;
                font-weight: 600;
                vertical-alignment: center;
                horizontal-alignment: center;
            }
        }
    }

    component ToolbarPill inherits Rectangle {
        in property <string> label;
        in property <string> value;
        callback clicked();
        border-radius: 8px;
        background: touch.has-hover ? Palette.foreground.transparentize(0.93) : Palette.alternate-background.transparentize(0.28);
        border-width: 1px;
        border-color: Palette.foreground.transparentize(0.9);
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.clicked(); }
        }
        HorizontalLayout {
            padding-left: 10px;
            padding-right: 10px;
            spacing: 6px;
            Text {
                text: root.label;
                color: Palette.foreground.transparentize(0.42);
                font-size: 10px;
                vertical-alignment: center;
            }
            Text {
                text: root.value;
                color: Palette.foreground;
                font-size: 11px;
                font-weight: 650;
                vertical-alignment: center;
            }
            Text {
                text: "▾";
                color: Palette.foreground.transparentize(0.42);
                font-size: 9px;
                vertical-alignment: center;
            }
        }
    }

    component ToolbarSwitch inherits Rectangle {
        in property <string> text;
        in property <bool> checked;
        callback toggled(bool);
        border-radius: 8px;
        background: touch.has-hover ? Palette.foreground.transparentize(0.94) : transparent;
        touch := TouchArea {
            mouse-cursor: pointer;
            clicked => { root.toggled(!root.checked); }
        }
        HorizontalLayout {
            padding-left: 6px;
            padding-right: 6px;
            spacing: 6px;
            Rectangle {
                width: 31px;
                background: transparent;
                Rectangle {
                    width: 29px;
                    height: 17px;
                    y: (parent.height - self.height) / 2;
                    border-radius: 8.5px;
                    background: root.checked ? Palette.accent-background.transparentize(0.18) : Palette.foreground.transparentize(0.82);
                    Rectangle {
                        width: 13px;
                        height: 13px;
                        y: 2px;
                        x: root.checked ? 14px : 2px;
                        border-radius: 6.5px;
                        background: root.checked ? #ffffff : Palette.foreground.transparentize(0.18);
                        animate x { duration: 110ms; easing: ease-out; }
                    }
                }
            }
            Text {
                text: root.text;
                color: Palette.foreground;
                font-size: 11px;
                vertical-alignment: center;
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
        background: root.selected ? Palette.accent-background.transparentize(0.78) : touch.has-hover ? Palette.foreground.transparentize(0.94) : transparent;
        border-width: root.selected ? 1px : 0px;
        border-color: Palette.accent-background.transparentize(0.58);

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
                color: root.selected ? Palette.accent-background : Palette.foreground.transparentize(0.18);
                font-size: 11px;
                font-weight: root.selected ? 700 : 500;
                vertical-alignment: center;
            }
        }
    }

    export component AppWindow inherits Window {
        title: "Space Net Monitor";
        preferred-width: 1180px;
        preferred-height: 720px;
        min-width: 480px;
        min-height: 340px;
        background: Palette.background;

        in-out property <string> filter_text: "";
        in-out property <bool> show_listening: false;
        in-out property <bool> paused: false;
        in-out property <bool> dark_theme: true;
        in-out property <int> refresh_index: 1;
        in-out property <int> group_index: 0;
        in-out property <int> sort_index: 0;
        in-out property <int> current_tab: 0;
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
        in-out property <[ConnRow]> conn_rows: [];
        in-out property <[AppRow]> app_rows: [];
        in-out property <[FavoriteRow]> favorite_rows: [];
        in-out property <[EventRow]> event_rows: [];
        in-out property <[SimpleRow]> top_app_rows: [];
        in-out property <[SimpleRow]> top_host_rows: [];
        in-out property <[SimpleRow]> top_service_rows: [];
        in-out property <[BlacklistRow]> blacklist_rows: [];
        in-out property <[NetworkRow]> network_rows: [];
        in-out property <[SimpleRow]> lan_rows: [];
        in-out property <[NetworkRow]> lan_device_rows: [];
        in-out property <string> blacklist_url_text: "";
        in-out property <string> security_indicator_count: "0";
        in-out property <string> security_match_count: "0";
        in-out property <string> security_source_count: "0";
        in-out property <int> security_update_index: 2;
        in-out property <string> geo_country_status: "Not installed";
        in-out property <string> geo_asn_status: "Not installed";
        in-out property <string> geo_coverage: "0%";
        in-out property <int> history_index: 0;
        in-out property <string> history_sample_count: "0";
        in-out property <string> history_connection_count: "0";
        in-out property <string> history_size_text: "0 B";
        in-out property <image> map_image;
        in-out property <string> map_detail_text: "No public endpoints enriched yet";
        in-out property <string> home_location_text: "";
        in-out property <bool> notify_favorites: true;
        in-out property <bool> notify_malware: true;
        in-out property <bool> notify_blacklist: true;
        in-out property <bool> sound_alerts: false;
        in-out property <string> selected_interface_text: "All interfaces";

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
        callback hide_to_tray();
        callback quit_requested();
        callback conn_clicked(int);
        callback conn_action(int, string);
        callback app_clicked(int);
        callback app_action(int, string);
        callback overview_clicked(int, string);
        callback overview_action(int, string, string);
        callback favorite_delete(int);
        callback blacklist_delete(int);
        callback blacklist_toggle(int);
        callback import_blacklist_file();
        callback import_blacklist_url();
        callback download_geoip();
        callback import_geoip_file();
        callback close_details();
        callback refresh_ui();
        callback help_requested();
        callback load_recommended_security();
        callback security_update_selected(int);
        callback update_blacklists_now();
        callback history_selected(int);
        callback export_history();
        callback import_history();
        callback clear_history();
        callback export_csv_report();
        callback home_location_changed(string);
        callback notify_favorites_changed(bool);
        callback notify_malware_changed(bool);
        callback notify_blacklist_changed(bool);
        callback sound_alerts_changed(bool);
        callback test_alert_sound();
        callback interface_row_clicked(int);
        callback interface_select_all();
        callback interface_select_none();

        public function apply_theme() {
            Palette.color-scheme = root.dark_theme ? ColorScheme.dark : ColorScheme.light;
        }

        VerticalLayout {
            padding: 10px;
            spacing: 8px;

            ScrollView {
                height: 34px;
                horizontal-stretch: 1;
                content-width: max(1120px, root.width - 20px);
            HorizontalLayout {
                width: max(1120px, root.width - 20px);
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
                        background: #4c8dff;
                    }
                }
                Text {
                    text: "Space Net Monitor";
                    color: Palette.foreground;
                    font-size: 16px;
                    font-weight: 700;
                    vertical-alignment: center;
                }
                Rectangle { width: 5px; }
                LineEdit {
                    width: 238px;
                    height: 30px;
                    placeholder-text: "Filter or app:name host:domain port:443…";
                    text <=> root.filter_text;
                    edited(text) => { root.filter_changed(text); }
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
                Rectangle { horizontal-stretch: 1; }
                ToolbarPill {
                    label: "Group";
                    value: root.group_index == 1 ? "Domain" : root.group_index == 2 ? "Country" : "Application";
                    clicked => { root.group_selected(root.group_index == 2 ? 0 : root.group_index + 1); }
                }
                ToolbarPill {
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
                    width: 29px;
                    height: 29px;
                    border-radius: 14.5px;
                    background: help_touch.has-hover ? Palette.accent-background.transparentize(0.25) : Palette.accent-background.transparentize(0.78);
                    border-width: 1px;
                    border-color: Palette.accent-background.transparentize(0.42);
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
                        color: Palette.accent-background;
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
                    background: Palette.alternate-background.transparentize(0.32);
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
                            title: "Events";
                            icon: @image-url("../assets/tabs/events.svg");
                            selected: root.current_tab == 6;
                            clicked => { root.current_tab = 6; }
                        }
                        IconTabButton {
                            title: "Settings";
                            icon: @image-url("../assets/tabs/settings.svg");
                            selected: root.current_tab == 7;
                            clicked => { root.current_tab = 7; }
                        }
                    }
                }

                }
                Rectangle { height: 1px; background: Palette.foreground.transparentize(0.9); }
                ScrollView {
                    vertical-stretch: 1;
                    horizontal-stretch: 1;
                    content-width: max(980px, root.width - 20px);
                    content-height: max(470px, root.height - 136px);
                    Rectangle {
                        width: max(980px, root.width - 20px);
                        height: max(470px, root.height - 136px);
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
                                    Text { text: "Network traffic"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                    Rectangle { horizontal-stretch: 1; }
                                    LegendDot { dot_color: #4c8dff; }
                                    Text { text: "download"; color: Palette.foreground; font-size: 10px; vertical-alignment: center; }
                                    LegendDot { dot_color: #2bc1a3; }
                                    Text { text: "upload"; color: Palette.foreground; font-size: 10px; vertical-alignment: center; }
                                    Rectangle { width: 8px; }
                                    Text { text: root.download_text; color: #4c8dff; font-size: 12px; font-weight: 700; vertical-alignment: center; }
                                    Text { text: root.upload_text; color: #2bc1a3; font-size: 12px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { width: 7px; }
                                    Text { text: root.chart_totals_text; color: Palette.foreground.transparentize(0.34); font-size: 10px; vertical-alignment: center; }
                                    if root.chart_hover_text != "": Text { text: root.chart_hover_text; color: Palette.accent-background; font-size: 10px; font-weight: 700; vertical-alignment: center; }
                                    if root.zoom_active: Button {
                                        text: "Reset zoom";
                                        height: 25px;
                                        clicked => { root.chart_reset_zoom(); }
                                    }
                                }
                                HorizontalLayout {
                                    vertical-stretch: 1;
                                    spacing: 5px;
                                    VerticalLayout {
                                        width: 56px;
                                        Text { text: root.chart_max_text; color: Palette.foreground.transparentize(0.25); font-size: 9px; horizontal-alignment: right; }
                                        Rectangle { vertical-stretch: 1; }
                                        Text { text: root.chart_mid_text; color: Palette.foreground.transparentize(0.25); font-size: 9px; horizontal-alignment: right; }
                                        Rectangle { vertical-stretch: 1; }
                                        Text { text: "0 B/s"; color: Palette.foreground.transparentize(0.25); font-size: 9px; horizontal-alignment: right; }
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
                                                background: #4c8dff33;
                                                border-width: 1px;
                                                border-color: #4c8dff88;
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
                                            Text { text: root.chart_time_left; color: Palette.foreground.transparentize(0.25); font-size: 9px; }
                                            Rectangle { horizontal-stretch: 1; }
                                            Text { text: root.chart_time_mid; color: Palette.foreground.transparentize(0.25); font-size: 9px; }
                                            Rectangle { horizontal-stretch: 1; }
                                            Text { text: root.chart_time_right; color: Palette.foreground.transparentize(0.25); font-size: 9px; }
                                        }
                                    }
                                }
                            }
                        }
                        Text {
                            height: 20px;
                            text: root.stats_scope_text;
                            color: Palette.foreground.transparentize(0.35);
                            font-size: 10px;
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
                                height: 24px;
                                border-radius: 5px;
                                background: #4c8dff.transparentize(0.86);
                                HorizontalLayout {
                                    padding-left: 9px;
                                    padding-right: 9px;
                                    Text { text: root.zoom_text; color: #4c8dff; font-size: 10px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    Text { text: "Reset from the chart"; color: Palette.foreground.transparentize(0.35); font-size: 9px; vertical-alignment: center; }
                                }
                            }
                            Rectangle {
                                height: 27px;
                                background: Palette.alternate-background;
                                border-radius: 6px;
                                HorizontalLayout {
                                    padding-left: 10px;
                                    padding-right: 10px;
                                    spacing: 6px;
                                    HeaderText { text: "Connection"; width: 250px; }
                                    HeaderText { text: "Proto"; width: 48px; }
                                    HeaderText { text: "Local"; width: 55px; }
                                    HeaderText { text: "Remote IP"; width: 125px; }
                                    HeaderText { text: "Port"; width: 48px; }
                                    HeaderText { text: "Service"; width: 95px; }
                                    HeaderText { text: "Country"; width: 52px; }
                                    HeaderText { text: "ASN"; width: 130px; }
                                    HeaderText { text: "State"; horizontal-stretch: 1; }
                                }
                            }
                            ListView {
                                vertical-stretch: 1;
                                for row[i] in root.conn_rows: Rectangle {
                                    height: row.is_group ? 30px : 27px;
                                    border-radius: 5px;
                                    background: row.selected ? Palette.accent-background.transparentize(0.72) : row.is_group ? Palette.alternate-background : transparent;
                                    ContextMenuArea {
                                        Menu {
                                            MenuItem { title: "Details"; activated => { root.conn_action(i, "details"); } }
                                            MenuItem { title: "Add app to favorites"; enabled: !row.is_group || row.group_kind == 0; activated => { root.conn_action(i, "fav-app"); } }
                                            MenuItem { title: "Add host to favorites"; enabled: !row.is_group; activated => { root.conn_action(i, "fav-host"); } }
                                            MenuSeparator {}
                                            MenuItem { title: row.expanded ? "Collapse group" : "Expand group"; enabled: row.is_group; activated => { root.conn_clicked(i); } }
                                        }
                                        Rectangle {
                                            background: transparent;
                                            TouchArea { clicked => { root.conn_clicked(i); } }
                                            HorizontalLayout {
                                                padding-left: 10px;
                                                padding-right: 10px;
                                                spacing: 6px;
                                                Rectangle { width: row.depth * 18px; }
                                                Text {
                                                    text: row.is_group ? (row.expanded ? "▾" : "▸") : "";
                                                    width: 14px;
                                                    color: Palette.foreground;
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
                                                }
                                                Text {
                                                    text: row.is_group ? row.label + "  ·  " + row.count : row.label;
                                                    width: 199px;
                                                    color: row.tone == 1 ? #f2555a : row.tone == 2 ? #eab676 : row.tone == 3 ? #55aa66 : Palette.foreground;
                                                    font-size: 12px;
                                                    font-weight: row.is_group ? 700 : 400;
                                                    vertical-alignment: center;
                                                }
                                                RowText { text: row.proto; width: 48px; }
                                                RowText { text: row.local; width: 55px; }
                                                RowText { text: row.ip; width: 125px; }
                                                RowText { text: row.port; width: 48px; }
                                                RowText { text: row.service; width: 95px; }
                                                RowText { text: row.country; width: 52px; color: row.country == "LAN" ? #55aa66 : Palette.foreground; }
                                                RowText { text: row.asn; width: 130px; color: Palette.foreground.transparentize(0.18); }
                                                RowText { text: row.state; horizontal-stretch: 1; }
                                            }
                                        }
                                    }
                                }
                            }
                            Rectangle {
                                height: 23px;
                                border-radius: 5px;
                                background: Palette.alternate-background;
                                HorizontalLayout {
                                    padding-left: 10px;
                                    spacing: 7px;
                                    LegendDot { dot_color: #f2555a; }
                                    Text { text: "malware / blacklist"; color: Palette.foreground; font-size: 10px; vertical-alignment: center; }
                                    Rectangle { width: 8px; }
                                    LegendDot { dot_color: #eab676; }
                                    Text { text: "favorite"; color: Palette.foreground; font-size: 10px; vertical-alignment: center; }
                                    Rectangle { width: 8px; }
                                    LegendDot { dot_color: #55aa66; }
                                    Text { text: "local network"; color: Palette.foreground; font-size: 10px; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    Text { text: "right-click a row for details"; color: Palette.foreground.transparentize(0.3); font-size: 10px; vertical-alignment: center; }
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
                                background: Palette.alternate-background;
                                border-radius: 6px;
                                HorizontalLayout {
                                    padding-left: 10px; padding-right: 10px; spacing: 8px;
                                    HeaderText { text: "Application"; width: 240px; }
                                    HeaderText { text: "Connections"; width: 100px; }
                                    HeaderText { text: "Destinations"; width: 110px; }
                                    HeaderText { text: "Remote ports"; horizontal-stretch: 1; }
                                }
                            }
                            ListView {
                                vertical-stretch: 1;
                                for row[i] in root.app_rows: Rectangle {
                                    height: 29px;
                                    border-radius: 5px;
                                    background: row.selected ? Palette.accent-background.transparentize(0.72) : transparent;
                                    ContextMenuArea {
                                        Menu {
                                            MenuItem { title: "Details"; activated => { root.app_action(i, "details"); } }
                                            MenuItem { title: "Open in Connections"; activated => { root.app_action(i, "connections"); } }
                                            MenuSeparator {}
                                            MenuItem { title: "Add app to favorites"; activated => { root.app_action(i, "fav-app"); } }
                                        }
                                        Rectangle {
                                            background: transparent;
                                            TouchArea { clicked => { root.app_clicked(i); } }
                                            HorizontalLayout {
                                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                                Rectangle {
                                                    width: 21px;
                                                    background: transparent;
                                                    Image {
                                                        source: row.icon;
                                                        width: 18px;
                                                        height: 18px;
                                                        x: (parent.width - self.width) / 2;
                                                        y: (parent.height - self.height) / 2;
                                                    }
                                                }
                                                RowText { text: row.app; width: 214px; }
                                                RowText { text: row.conns; width: 100px; }
                                                RowText { text: row.dests; width: 110px; }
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
                        padding: 8px;
                        spacing: 4px;
                        Rectangle {
                            height: 27px;
                            background: Palette.alternate-background;
                            border-radius: 6px;
                            HorizontalLayout {
                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                HeaderText { text: "Type"; width: 110px; }
                                HeaderText { text: "Value"; width: 350px; }
                                HeaderText { text: "Note"; horizontal-stretch: 1; }
                                HeaderText { text: ""; width: 82px; }
                            }
                        }
                        ListView {
                            vertical-stretch: 1;
                            for row in root.favorite_rows: Rectangle {
                                height: 30px;
                                HorizontalLayout {
                                    padding-left: 10px; padding-right: 10px; spacing: 8px;
                                    RowText { text: row.kind; width: 110px; }
                                    RowText { text: row.value; width: 350px; }
                                    RowText { text: row.note; horizontal-stretch: 1; }
                                    Button { text: "Remove"; width: 82px; clicked => { root.favorite_delete(row.id); } }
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
                            height: 96px;
                            spacing: 8px;
                            SecurityCard {
                                title: "Country database";
                                value: root.geo_country_status;
                                explanation: "Offline country lookup for public IP addresses.";
                            }
                            SecurityCard {
                                title: "ASN database";
                                value: root.geo_asn_status;
                                explanation: "Offline network-owner lookup, such as cloud providers and ISPs.";
                            }
                            SecurityCard {
                                title: "Enriched endpoints";
                                value: root.geo_coverage;
                                explanation: "Current public connections with country or ASN context.";
                            }
                        }

                        Panel {
                            height: 148px;
                            VerticalLayout {
                                padding: 11px;
                                spacing: 7px;
                                Text { text: "Offline GeoIP and ASN intelligence"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                Text {
                                    text: "Databases are stored locally and queried offline. Download the free DB-IP Lite country and ASN databases, or import compatible MMDB files you already have. No destination addresses are sent to a lookup service.";
                                    color: Palette.foreground.transparentize(0.3);
                                    font-size: 10px;
                                    wrap: word-wrap;
                                }
                                HorizontalLayout {
                                    spacing: 7px;
                                    Button { text: "Download / update DB-IP Lite"; width: 210px; clicked => { root.download_geoip(); } }
                                    Button { text: "Import MMDB file"; width: 138px; clicked => { root.import_geoip_file(); } }
                                    LineEdit {
                                        width: 150px;
                                        height: 28px;
                                        placeholder-text: "Home lat,lon";
                                        text <=> root.home_location_text;
                                        edited(text) => { root.home_location_changed(text); }
                                    }
                                    Rectangle { horizontal-stretch: 1; }
                                }
                                Text {
                                    text: "Database attribution: IP Geolocation by DB-IP, CC BY 4.0 — https://db-ip.com";
                                    color: Palette.foreground.transparentize(0.42);
                                    font-size: 9px;
                                }
                            }
                        }

                        Panel {
                            height: 104px;
                            VerticalLayout {
                                padding: 9px;
                                spacing: 4px;
                                HorizontalLayout {
                                    height: 24px;
                                    Text { text: "Local network interfaces"; color: Palette.foreground; font-size: 12px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    Button { text: "All"; width: 48px; height: 23px; clicked => { root.interface_select_all(); } }
                                    Button { text: "None"; width: 54px; height: 23px; clicked => { root.interface_select_none(); } }
                                }
                                HorizontalLayout {
                                    height: 20px;
                                    padding-left: 6px;
                                    padding-right: 6px;
                                    spacing: 8px;
                                    HeaderText { text: "Interface"; width: 105px; }
                                    HeaderText { text: "Addresses"; horizontal-stretch: 1; }
                                    HeaderText { text: "MAC"; width: 130px; }
                                    HeaderText { text: "MTU"; width: 48px; }
                                    HeaderText { text: "Current"; width: 142px; }
                                    HeaderText { text: "Link"; width: 76px; }
                                }
                                ListView {
                                    vertical-stretch: 1;
                                    for row[index] in root.network_rows: Rectangle {
                                        height: 24px;
                                        background: row.selected ? #3b82f6.transparentize(0.86) : transparent;
                                        border-radius: 4px;
                                        HorizontalLayout {
                                            padding-left: 6px;
                                            padding-right: 6px;
                                            spacing: 8px;
                                            RowText { text: row.name; width: 105px; }
                                            RowText { text: row.addresses; horizontal-stretch: 1; }
                                            RowText { text: row.mac; width: 130px; color: Palette.foreground.transparentize(0.3); }
                                            RowText { text: row.mtu; width: 48px; }
                                            RowText { text: row.rate; width: 142px; color: #4c8dff; }
                                            RowText { text: row.speed; width: 76px; }
                                        }
                                        TouchArea {
                                            mouse-cursor: pointer;
                                            clicked => { root.interface_row_clicked(index); }
                                        }
                                    }
                                }
                            }
                        }

                        Panel {
                            height: 92px;
                            VerticalLayout {
                                padding: 9px;
                                spacing: 4px;
                                Text { text: "LAN endpoints"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                ListView {
                                    vertical-stretch: 1;
                                    for row in root.lan_rows: Rectangle {
                                        height: 23px;
                                        HorizontalLayout {
                                            padding-left: 6px;
                                            padding-right: 6px;
                                            spacing: 8px;
                                            RowText { text: row.name; horizontal-stretch: 1; }
                                            RowText { text: row.count; width: 150px; color: Palette.foreground.transparentize(0.3); horizontal-alignment: right; }
                                        }
                                    }
                                }
                                if root.lan_rows.length == 0: Text {
                                    height: 22px;
                                    text: "No private or link-local remote endpoints are currently active.";
                                    color: Palette.foreground.transparentize(0.42);
                                    font-size: 10px;
                                    vertical-alignment: center;
                                }
                            }
                        }

                        Panel {
                            height: 104px;
                            VerticalLayout {
                                padding: 9px;
                                spacing: 4px;
                                Text { text: "LAN neighbor table"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                HorizontalLayout {
                                    height: 20px;
                                    padding-left: 6px;
                                    padding-right: 6px;
                                    spacing: 8px;
                                    HeaderText { text: "IP / name"; width: 170px; }
                                    HeaderText { text: "MAC"; width: 135px; }
                                    HeaderText { text: "Interface"; width: 105px; }
                                    HeaderText { text: "State"; horizontal-stretch: 1; }
                                }
                                ListView {
                                    vertical-stretch: 1;
                                    for row in root.lan_device_rows: Rectangle {
                                        height: 23px;
                                        HorizontalLayout {
                                            padding-left: 6px;
                                            padding-right: 6px;
                                            spacing: 8px;
                                            RowText { text: row.name; width: 170px; }
                                            RowText { text: row.mac; width: 135px; color: Palette.foreground.transparentize(0.3); }
                                            RowText { text: row.mtu; width: 105px; }
                                            RowText { text: row.speed; horizontal-stretch: 1; color: Palette.foreground.transparentize(0.3); }
                                        }
                                    }
                                }
                                if root.lan_device_rows.length == 0: Text {
                                    height: 20px;
                                    text: "No neighbor entries are currently available from the operating system.";
                                    color: Palette.foreground.transparentize(0.42);
                                    font-size: 10px;
                                    vertical-alignment: center;
                                }
                            }
                        }

                        Panel {
                            vertical-stretch: 1;
                            VerticalLayout {
                                padding: 10px;
                                spacing: 7px;
                                HorizontalLayout {
                                    height: 24px;
                                    Text { text: "Connection map"; color: Palette.foreground; font-size: 12px; font-weight: 700; vertical-alignment: center; }
                                    Rectangle { horizontal-stretch: 1; }
                                    LegendDot { dot_color: #4c8dff; }
                                    Text { text: "endpoint countries"; color: Palette.foreground; font-size: 10px; vertical-alignment: center; }
                                    Text { text: "country-level positions"; color: Palette.foreground.transparentize(0.42); font-size: 10px; vertical-alignment: center; }
                                }
                                Rectangle {
                                    vertical-stretch: 1;
                                    border-radius: 9px;
                                    clip: true;
                                    border-width: 1px;
                                    border-color: Palette.foreground.transparentize(0.88);
                                    Image {
                                        source: root.map_image;
                                        width: parent.width;
                                        height: parent.height;
                                        image-fit: fill;
                                    }
                                }
                                Text {
                                    height: 32px;
                                    text: root.map_detail_text;
                                    color: Palette.foreground.transparentize(0.25);
                                    font-size: 10px;
                                    wrap: word-wrap;
                                }
                            }
                        }
                    }

                    if root.current_tab == 5:                     VerticalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 10px;
                        spacing: 9px;

                        HorizontalLayout {
                            height: 96px;
                            spacing: 8px;
                            SecurityCard {
                                title: "Active indicators";
                                value: root.security_indicator_count;
                                explanation: "Domains, IP addresses, CIDR ranges, and IP:port pairs currently being matched.";
                            }
                            SecurityCard {
                                title: "Live matches";
                                value: root.security_match_count;
                                explanation: "Current connections matching an indicator. Matches are red and written to Events.";
                            }
                            SecurityCard {
                                title: "Sources";
                                value: root.security_source_count;
                                explanation: "Files, URLs, and built-in collections that supplied these indicators.";
                            }
                        }

                        Panel {
                            height: 176px;
                            VerticalLayout {
                                padding: 11px;
                                spacing: 7px;
                                Text { text: "Import threat indicators"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                Text {
                                    text: "Use one domain per line, hosts-file entries, plain IP addresses, CIDR ranges, or IP:port pairs. Matching is local-only; no connection data leaves this machine.";
                                    color: Palette.foreground.transparentize(0.3);
                                    font-size: 10px;
                                    wrap: word-wrap;
                                }
                                HorizontalLayout {
                                    spacing: 7px;
                                    LineEdit {
                                        horizontal-stretch: 1;
                                        placeholder-text: "https://example.org/blocklist.txt";
                                        text <=> root.blacklist_url_text;
                                    }
                                    Button { text: "Add URL"; width: 82px; clicked => { root.import_blacklist_url(); } }
                                    Button { text: "Import file"; width: 92px; clicked => { root.import_blacklist_file(); } }
                                    Button { text: "Recommended"; width: 104px; clicked => { root.load_recommended_security(); } }
                                }
                                HorizontalLayout {
                                    spacing: 7px;
                                    Text { text: "Automatic updates"; color: Palette.foreground; font-size: 11px; vertical-alignment: center; }
                                    ComboBox {
                                        width: 100px;
                                        model: ["Off", "Hourly", "Daily", "Weekly"];
                                        current-index <=> root.security_update_index;
                                        selected(_) => { root.security_update_selected(self.current-index); }
                                    }
                                    Button { text: "Update URL lists now"; width: 150px; clicked => { root.update_blacklists_now(); } }
                                    Text {
                                        text: "Refreshing a URL replaces its previous entries after a successful download.";
                                        color: Palette.foreground.transparentize(0.38);
                                        font-size: 9px;
                                        vertical-alignment: center;
                                    }
                                    Rectangle { horizontal-stretch: 1; }
                                }
                            }
                        }

                        Panel {
                            vertical-stretch: 1;
                            VerticalLayout {
                                padding: 8px;
                                spacing: 4px;
                                HorizontalLayout {
                                    height: 24px;
                                    padding-left: 8px;
                                    padding-right: 8px;
                                    spacing: 8px;
                                    HeaderText { text: "Type"; width: 78px; }
                                    HeaderText { text: "Indicator"; horizontal-stretch: 1; }
                                    HeaderText { text: "Source"; width: 140px; }
                                    HeaderText { text: "Used"; width: 48px; }
                                    HeaderText { text: "Last used"; width: 128px; }
                                    HeaderText { text: ""; width: 142px; }
                                }
                                Rectangle { height: 1px; background: Palette.foreground.transparentize(0.9); }
                                ListView {
                                    vertical-stretch: 1;
                                    for row in root.blacklist_rows: Rectangle {
                                        height: 30px;
                                        border-radius: 5px;
                                        background: transparent;
                                        opacity: row.enabled ? 1.0 : 0.48;
                                        HorizontalLayout {
                                            padding-left: 8px;
                                            padding-right: 8px;
                                            spacing: 8px;
                                            RowText { text: row.kind; width: 78px; color: #f2555a; }
                                            RowText { text: row.value; horizontal-stretch: 1; }
                                            RowText { text: row.source; width: 140px; color: Palette.foreground.transparentize(0.32); }
                                            RowText { text: row.usage; width: 48px; color: Palette.foreground.transparentize(0.22); }
                                            RowText { text: row.last_used; width: 128px; color: Palette.foreground.transparentize(0.32); }
                                            Button { text: row.enabled ? "Disable" : "Enable"; width: 66px; clicked => { root.blacklist_toggle(row.id); } }
                                            Button { text: "Remove"; width: 70px; clicked => { root.blacklist_delete(row.id); } }
                                        }
                                    }
                                }
                                Text {
                                    text: "Red connection rows mean a known malware/worm service port or a match with one of these indicators.";
                                    color: Palette.foreground.transparentize(0.38);
                                    font-size: 10px;
                                }
                            }
                        }
                    }

                    if root.current_tab == 6:                     VerticalLayout {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        padding: 8px;
                        spacing: 4px;
                        Rectangle {
                            height: 27px;
                            background: Palette.alternate-background;
                            border-radius: 6px;
                            HorizontalLayout {
                                padding-left: 10px; padding-right: 10px; spacing: 8px;
                                HeaderText { text: "Time"; width: 145px; }
                                HeaderText { text: "Type"; width: 110px; }
                                HeaderText { text: "Event"; horizontal-stretch: 1; }
                            }
                        }
                        ListView {
                            vertical-stretch: 1;
                            for row in root.event_rows: Rectangle {
                                height: 28px;
                                HorizontalLayout {
                                    padding-left: 10px; padding-right: 10px; spacing: 8px;
                                    RowText { text: row.time; width: 145px; }
                                    RowText { text: row.kind; width: 110px; }
                                    RowText { text: row.text; horizontal-stretch: 1; }
                                }
                            }
                        }
                        Text {
                            height: 22px;
                            text: "Live connection starts appear first, followed by alerts, imports, GeoIP updates, and lifecycle messages. The live log is memory-only; alert and settings events are stored locally.";
                            color: Palette.foreground.transparentize(0.38);
                            font-size: 10px;
                            vertical-alignment: center;
                        }
                    }

                    if root.current_tab == 7:                     ScrollView {
                            vertical-stretch: 1;
                            horizontal-stretch: 1;
                        VerticalLayout {
                            padding: 10px;
                            spacing: 9px;

                            HorizontalLayout {
                                height: 96px;
                                spacing: 8px;
                                SecurityCard {
                                    title: "Traffic samples";
                                    value: root.history_sample_count;
                                    explanation: "System-wide download/upload rates retained for chart history.";
                                }
                                SecurityCard {
                                    title: "Connection records";
                                    value: root.history_connection_count;
                                    explanation: "Observed socket lifetimes retained for time-range filtering.";
                                }
                                SecurityCard {
                                    title: "Database size";
                                    value: root.history_size_text;
                                    explanation: "Local SQLite storage, including settings, events, and caches.";
                                }
                            }

                            Panel {
                                height: 92px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Desktop notifications"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 18px;
                                        ToolbarSwitch {
                                            text: "Favorites";
                                            checked: root.notify_favorites;
                                            toggled(value) => {
                                                root.notify_favorites = value;
                                                root.notify_favorites_changed(value);
                                            }
                                        }
                                        ToolbarSwitch {
                                            text: "Malware ports";
                                            checked: root.notify_malware;
                                            toggled(value) => {
                                                root.notify_malware = value;
                                                root.notify_malware_changed(value);
                                            }
                                        }
                                        ToolbarSwitch {
                                            text: "Threat indicators";
                                            checked: root.notify_blacklist;
                                            toggled(value) => {
                                                root.notify_blacklist = value;
                                                root.notify_blacklist_changed(value);
                                            }
                                        }
                                        ToolbarSwitch {
                                            text: "Sound";
                                            checked: root.sound_alerts;
                                            toggled(value) => {
                                                root.sound_alerts = value;
                                                root.sound_alerts_changed(value);
                                            }
                                        }
                                        ToolbarButton { text: "Test"; clicked => { root.test_alert_sound(); } }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: "Alerts are always written to Events; these switches control desktop notifications and optional alert sound. Sound uses the operating-system audio player when available.";
                                        color: Palette.foreground.transparentize(0.35);
                                        font-size: 10px;
                                    }
                                }
                            }

                            Panel {
                                height: 94px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Monitored interface"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: root.selected_interface_text; color: #3b82f6; font-size: 11px; font-weight: 700; vertical-alignment: center; }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                    Text {
                                        text: "Click interface rows in Intelligence to toggle them. Use All or None for bulk selection. Connection sockets remain system-wide; bandwidth charts use the union of selected interfaces.";
                                        color: Palette.foreground.transparentize(0.3);
                                        font-size: 10px;
                                        wrap: word-wrap;
                                    }
                                }
                            }

                            Panel {
                                height: 122px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "History retention"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                    Text {
                                        text: "History is sampled about every five seconds to remain lightweight. Older rows are pruned automatically. Exact per-process byte volumes require capture mode; unprivileged monitoring records socket lifetimes and system-wide rates.";
                                        color: Palette.foreground.transparentize(0.3);
                                        font-size: 10px;
                                        wrap: word-wrap;
                                    }
                                    HorizontalLayout {
                                        spacing: 8px;
                                        Text { text: "Keep history"; color: Palette.foreground; font-size: 11px; vertical-alignment: center; }
                                        ComboBox {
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
                                height: 128px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Import, export, and cleanup"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                    Text {
                                        text: "JSON export/import preserves history. CSV report writes traffic, connection, and event files; when chart zoom is active, traffic and connection rows are limited to the selected period.";
                                        color: Palette.foreground.transparentize(0.3);
                                        font-size: 10px;
                                        wrap: word-wrap;
                                    }
                                    HorizontalLayout {
                                        spacing: 7px;
                                        Button { text: "Export history"; width: 116px; clicked => { root.export_history(); } }
                                        Button { text: "Import history"; width: 116px; clicked => { root.import_history(); } }
                                        Button { text: "Export CSV report"; width: 130px; clicked => { root.export_csv_report(); } }
                                        Button { text: "Clear history"; width: 108px; clicked => { root.clear_history(); } }
                                        Rectangle { horizontal-stretch: 1; }
                                    }
                                }
                            }

                            Panel {
                                height: 112px;
                                VerticalLayout {
                                    padding: 11px;
                                    spacing: 7px;
                                    Text { text: "Capture-mode boundary"; color: Palette.foreground; font-size: 12px; font-weight: 700; }
                                    Text {
                                        text: "Space Net Monitor is useful without administrator privileges, but socket-table monitoring cannot know exactly how many bytes each process transferred inside a historical burst. Packet capture/eBPF integration is planned for true per-process volumes, passive DNS accuracy, payload metadata, and anomaly detection.";
                                        color: Palette.foreground;
                                        font-size: 10px;
                                        wrap: word-wrap;
                                    }
                                }
                            }
                        }
                    }
                }
            }


                    }
                }
            Rectangle {
                height: 28px;
                background: Palette.alternate-background;
                HorizontalLayout {
                    padding-left: 12px;
                    padding-right: 12px;
                    Text { text: root.status_text; color: Palette.foreground; font-size: 11px; vertical-alignment: center; }
                    Rectangle { horizontal-stretch: 1; }
                    Text { text: root.download_text; color: #4c8dff; font-size: 11px; font-weight: 700; vertical-alignment: center; }
                    Text { text: root.upload_text; color: #2bc1a3; font-size: 11px; font-weight: 700; vertical-alignment: center; }
                }
            }
        }

        if root.details_visible: DetailsPanel {
            x: root.width - self.width - 10px;
            y: 52px;
            width: min(304px, max(180px, root.width - 24px));
            height: max(240px, root.height - 82px);
            details_title: root.details_title;
            details_subtitle: root.details_subtitle;
            stat_left_label: root.details_stat_left_label;
            stat_left_value: root.details_stat_left_value;
            stat_right_label: root.details_stat_right_label;
            stat_right_value: root.details_stat_right_value;
            details_icon: root.details_icon;
            detail_rows: root.detail_rows;
            close_details => { root.close_details(); }
        }
    }

    export component TrayPanel inherits Window {
        title: "Space Net Monitor — Activity";
        preferred-width: 420px;
        preferred-height: 470px;
        always-on-top: true;
        background: Palette.background;
        in-out property <image> chart_image;
        in-out property <string> bandwidth_text: "▼ 0 B/s   ▲ 0 B/s";
        in-out property <string> status_text: "";
        in-out property <bool> dark_theme: true;
        in-out property <[SimpleRow]> top_rows: [];
        in-out property <[EventRow]> event_rows: [];
        callback open_main();
        callback quit_app();

        public function apply_theme() {
            Palette.color-scheme = root.dark_theme ? ColorScheme.dark : ColorScheme.light;
        }

        VerticalLayout {
            padding: 12px;
            spacing: 9px;
            HorizontalLayout {
                Text { text: "Network activity"; color: Palette.foreground; font-size: 15px; font-weight: 700; vertical-alignment: center; }
                Rectangle { horizontal-stretch: 1; }
                Button { text: "Open"; width: 68px; clicked => { root.open_main(); } }
                Button { text: "Quit"; width: 62px; clicked => { root.quit_app(); } }
            }
            Text { text: root.bandwidth_text; color: #4c8dff; font-size: 13px; font-weight: 700; }
            Panel {
                height: 150px;
                VerticalLayout {
                    padding: 8px;
                    Text { text: "Traffic"; color: Palette.foreground; font-size: 11px; font-weight: 700; }
                    Image { source: root.chart_image; vertical-stretch: 1; }
                }
            }
            Panel {
                vertical-stretch: 1;
                VerticalLayout {
                    padding: 8px;
                    spacing: 3px;
                    Text { text: "Most active apps"; color: Palette.foreground; font-size: 11px; font-weight: 700; }
                    for row in root.top_rows: HorizontalLayout {
                        height: 22px;
                        Text { text: row.name; color: Palette.foreground; font-size: 11px; horizontal-stretch: 1; }
                        Text { text: row.count; color: Palette.foreground; font-size: 11px; horizontal-alignment: right; }
                    }
                }
            }
            Panel {
                height: 105px;
                VerticalLayout {
                    padding: 8px;
                    spacing: 3px;
                    Text { text: "Recent alerts"; color: Palette.foreground; font-size: 11px; font-weight: 700; }
                    for row in root.event_rows: Text {
                        text: row.time + "  " + row.text;
                        color: Palette.foreground;
                        font-size: 10px;
                        overflow: elide;
                    }
                }
            }
            Text { text: root.status_text; color: Palette.foreground.transparentize(0.25); font-size: 10px; }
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
            MenuItem {
                title: root.status_rate;
                enabled: false;
            }
            MenuItem {
                title: root.status_connections;
                enabled: false;
            }
            MenuItem {
                title: root.status_top;
                enabled: false;
            }
            MenuSeparator {}
            MenuItem { title: "Open quick activity"; activated => { root.show_panel(); } }
            MenuItem { title: "Open Space Net Monitor"; activated => { root.show_window(); } }
            MenuSeparator {}
            MenuItem { title: "Quit"; activated => { root.quit_app(); } }
        }
    }
}
