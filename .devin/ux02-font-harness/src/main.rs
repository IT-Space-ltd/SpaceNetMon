slint::slint! {
    #[edition = "1.19"]
    import { Palette } from "std-widgets.slint";
    import { ItSpaceTheme } from "../../../crates/snm-app/src/theme.slint";

    component Specimen inherits Rectangle {
        in property <string> sample;
        in property <length> size;
        in property <int> weight: 500;
        width: 250px;
        height: 28px;
        Text {
            x: 0px;
            y: 0px;
            text: root.sample;
            color: #f4f4f4;
            font-size: root.size;
            font-weight: root.weight;
        }
    }

    export component Harness inherits Window {
        title: "UX02 font harness";
        width: 920px;
        height: 420px;
        background: ItSpaceTheme.surface-opaque;
        init => {
            Palette.color-scheme = ColorScheme.dark;
        }

        Text { x: 24px; y: 12px; text: "validated"; color: ItSpaceTheme.accent; font-size: 13px; font-weight: 700; }
        Text { x: 274px; y: 12px; text: "Settings"; color: ItSpaceTheme.accent; font-size: 13px; font-weight: 700; }
        Text { x: 524px; y: 12px; text: "Assistant"; color: ItSpaceTheme.accent; font-size: 13px; font-weight: 700; }
        Text { x: 724px; y: 12px; text: "Firewall"; color: ItSpaceTheme.accent; font-size: 13px; font-weight: 700; }

        Specimen { x: 24px; y: 48px; size: 14px; sample: "Abcdefg row"; weight: 500; }
        Specimen { x: 274px; y: 48px; size: 14px; sample: "Abcdefg row"; weight: 500; }
        Specimen { x: 524px; y: 48px; size: 14px; sample: "Abcdefg row"; weight: 500; }
        Specimen { x: 724px; y: 48px; size: 14px; sample: "Abcdefg row"; weight: 500; }

        Specimen { x: 24px; y: 108px; size: 13px; sample: "Abcdefg status"; weight: 500; }
        Specimen { x: 274px; y: 108px; size: 13px; sample: "Abcdefg status"; weight: 500; }
        Specimen { x: 524px; y: 108px; size: 13px; sample: "Abcdefg status"; weight: 500; }
        Specimen { x: 724px; y: 108px; size: 13px; sample: "Abcdefg status"; weight: 500; }

        Specimen { x: 24px; y: 168px; size: 12px; sample: "Abcdefg caption"; weight: 500; }
        Specimen { x: 274px; y: 168px; size: 12px; sample: "Abcdefg caption"; weight: 500; }
        Specimen { x: 524px; y: 168px; size: 12px; sample: "Abcdefg caption"; weight: 500; }
        Specimen { x: 724px; y: 168px; size: 12px; sample: "Abcdefg caption"; weight: 500; }

        Specimen { x: 24px; y: 228px; size: 12px; sample: "Abcdefg action"; weight: 700; }
        Specimen { x: 274px; y: 228px; size: 12px; sample: "Abcdefg action"; weight: 700; }
        Specimen { x: 524px; y: 228px; size: 12px; sample: "Abcdefg action"; weight: 700; }
        Specimen { x: 724px; y: 228px; size: 12px; sample: "Abcdefg action"; weight: 700; }

        Specimen { x: 24px; y: 288px; size: 14px; sample: "Abcdefg navigation"; weight: 650; }
        Specimen { x: 274px; y: 288px; size: 14px; sample: "Abcdefg navigation"; weight: 650; }
        Specimen { x: 524px; y: 288px; size: 14px; sample: "Abcdefg navigation"; weight: 650; }
        Specimen { x: 724px; y: 288px; size: 14px; sample: "Abcdefg navigation"; weight: 650; }
    }
}

fn main() {
    let harness = Harness::new().expect("harness component");
    slint::Timer::single_shot(std::time::Duration::from_millis(1200), || {
        println!(
            "ROLES row_body=14 secondary_status=13 dense_caption=12 action_chip=12 navigation=14"
        );
    });
    harness.run().expect("run harness");
}
