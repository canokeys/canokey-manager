use super::{list_targets, CliResult};
use ckman_transport::pcsc::Pcsc;

pub fn run(serials_only: bool, selection: super::Selection<'_>) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let targets = list_targets(&pcsc, selection)?;
    for target in targets {
        if selection
            .device
            .is_some_and(|serial| target.serial() != Some(serial))
        {
            continue;
        }
        let target = selection.bind(target)?;
        let info = target.profile.info();
        let serial = target.serial();
        if serials_only {
            if let Some(serial) = serial {
                println!("{serial}");
            }
            continue;
        }
        let model = info.model().unwrap_or("CanoKey");
        let firmware = String::from_utf8_lossy(info.firmware_text());
        match serial {
            Some(serial) => println!("{model} (firmware {firmware}) Serial: {serial}"),
            None => println!("{model} (firmware {firmware})"),
        }
    }
    Ok(())
}
