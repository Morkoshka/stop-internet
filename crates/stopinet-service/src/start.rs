//! Whether the service protects after a start, or stays off because
//! `stopinet panic` has switched it off.
//!
//! After a crash Windows starts the service again. If `panic` ran in the
//! pause before that, this restart must not bring the blocking back. Any
//! other start means protection, and so does anything that is not clear.

use stopinet_win::panic_mark;
use stopinet_win::scm::{self, StartReason};
use windows_service::service_control_handler::ServiceStatusHandle;

use crate::log::Log;

/// What to do after a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    /// Remove the mark of `panic`, if any, and run as usual.
    Protect,
    /// Leave the mark and end without an error and without filters.
    StayOff,
}

/// `None` stands for what Windows did not tell.
fn decide(reason: Option<StartReason>, marked: Option<bool>) -> Decision {
    match (reason, marked) {
        (Some(StartReason::AfterFailure), Some(true)) => Decision::StayOff,
        _ => Decision::Protect,
    }
}

/// Whether the service has to stay off. If not, the mark of `panic` is
/// removed: it must not switch off a restart after a later crash.
pub fn stays_off(status: &ServiceStatusHandle, log: &mut Log) -> bool {
    let reason = scm::start_reason(status)
        .inspect_err(|error| {
            log.write(format_args!(
                "cannot read why Windows started the service ({error}), starting as usual"
            ));
        })
        .ok();
    let marked = panic_mark::is_left()
        .inspect_err(|error| {
            log.write(format_args!(
                "cannot read the mark of `stopinet panic` ({error}), starting as usual"
            ));
        })
        .ok();
    if decide(reason, marked) == Decision::StayOff {
        log.write(
            "restarted by Windows after a failure, but `stopinet panic` switched protection \
             off: staying off until the service is started again",
        );
        return true;
    }
    match panic_mark::clear() {
        Ok(true) => log.write("started again after `stopinet panic`, protection returns"),
        Ok(false) => {}
        Err(error) => log.write(format_args!(
            "cannot remove the mark of `stopinet panic` ({error}): after a crash the service \
             would stay off"
        )),
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_restart_after_a_failure_with_the_mark_stays_off() {
        let reasons = [
            None,
            Some(StartReason::Other),
            Some(StartReason::AfterFailure),
        ];
        let marks = [None, Some(false), Some(true)];
        for reason in reasons {
            for marked in marks {
                let expected = if reason == Some(StartReason::AfterFailure) && marked == Some(true)
                {
                    Decision::StayOff
                } else {
                    Decision::Protect
                };
                assert_eq!(decide(reason, marked), expected, "{reason:?}, {marked:?}");
            }
        }
    }
}
