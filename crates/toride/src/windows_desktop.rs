use std::path::Path;

use color_eyre::eyre::{Result, WrapErr, bail, eyre};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_REQUEST_REFUSED, RPC_E_CHANGED_MODE,
    SCHED_E_USER_NOT_LOGGED_ON, VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ILogonTrigger, IRegisteredTask, ITaskDefinition, ITaskFolder, ITaskService,
    TASK_ACTION_EXEC, TASK_CREATE, TASK_CREATE_OR_UPDATE, TASK_CREATION, TASK_INSTANCES_IGNORE_NEW,
    TASK_LOGON_INTERACTIVE_TOKEN, TASK_LOGON_TYPE, TASK_RUNLEVEL_LUA, TASK_RUNLEVEL_TYPE,
    TASK_STATE_RUNNING, TASK_TRIGGER_LOGON, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, HRESULT, Interface};

const AUTHOR: &str = "toride";
const ARGUMENTS: &str = "server start";

struct Account {
    qualified: String,
    name: String,
}

struct ComApartment(bool);

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() }
        }
    }
}

pub fn configure(hc: &Path) -> Result<()> {
    if !hc.is_absolute() {
        bail!("herdr-core path {} is not absolute", hc.display());
    }
    let exe = hc
        .to_str()
        .ok_or_else(|| eyre!("herdr-core path {} is not valid UTF-8", hc.display()))?;
    let dir = hc
        .parent()
        .and_then(Path::to_str)
        .ok_or_else(|| eyre!("herdr-core path {} has no parent directory", hc.display()))?;
    let account = current_account()?;
    let _com = enter_com()?;
    unsafe { configure_task(exe, dir, &account) }
}

fn current_account() -> Result<Account> {
    use windows::Win32::Security::Authentication::Identity::{GetUserNameExW, NameSamCompatible};
    use windows::core::PWSTR;
    let mut buf = [0u16; 512];
    let mut len = u32::try_from(buf.len())?;
    // Read the authenticated account, including its domain, from the current token.
    if !unsafe {
        GetUserNameExW(
            NameSamCompatible,
            Some(PWSTR(buf.as_mut_ptr())),
            &raw mut len,
        )
    } {
        return Err(std::io::Error::last_os_error()).wrap_err("reading the logon account");
    }
    let qualified = String::from_utf16(&buf[..len as usize])?;
    let name = qualified.rsplit('\\').next().unwrap_or_default().to_owned();
    if name.is_empty() || qualified.to_ascii_uppercase().starts_with("NT AUTHORITY\\") {
        bail!("run the Herdr installer as the Windows desktop user");
    }
    Ok(Account { qualified, name })
}

fn enter_com() -> Result<ComApartment> {
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if hr == RPC_E_CHANGED_MODE {
        return Ok(ComApartment(false));
    }
    hr.ok().wrap_err("initializing COM")?;
    Ok(ComApartment(true))
}

unsafe fn configure_task(exe: &str, dir: &str, account: &Account) -> Result<()> {
    // COM is initialized on the calling thread. All interface handles and
    // out parameters remain live for the duration of each synchronous call.
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
            .wrap_err("creating the Task Scheduler service")?;
        let empty = VARIANT::default();
        service
            .Connect(&empty, &empty, &empty, &empty)
            .wrap_err("connecting to Task Scheduler")?;
        let folder = service
            .GetFolder(&BSTR::from("\\"))
            .wrap_err("opening the Task Scheduler root folder")?;
        let task_name = format!("Toride Herdr Server ({})", account.name);
        let path = BSTR::from(task_name.as_str());

        let task = match folder.GetTask(&path) {
            Ok(task) => {
                let definition = task.Definition()?;
                if matches(&definition, exe, account)? {
                    task
                } else if read(|b| definition.RegistrationInfo()?.Author(b))? == AUTHOR {
                    register(
                        &service,
                        &folder,
                        &path,
                        exe,
                        dir,
                        account,
                        TASK_CREATE_OR_UPDATE,
                    )?
                } else {
                    bail!(
                        "scheduled task \"{task_name}\" already exists and was not created by toride; remove or rename it and retry"
                    );
                }
            }
            Err(err) if is_missing(err.code()) => {
                register(&service, &folder, &path, exe, dir, account, TASK_CREATE)?
            }
            Err(err) => {
                return Err(err).wrap_err(format!("reading scheduled task \"{task_name}\""));
            }
        };
        start(&task, &task_name, account)
    }
}

unsafe fn matches(definition: &ITaskDefinition, exe: &str, account: &Account) -> Result<bool> {
    // COM is initialized on the calling thread. All interface handles and
    // out parameters remain live for the duration of each synchronous call.
    unsafe {
        let principal = definition.Principal()?;
        let mut logon = TASK_LOGON_TYPE::default();
        principal.LogonType(&raw mut logon)?;
        let mut level = TASK_RUNLEVEL_TYPE::default();
        principal.RunLevel(&raw mut level)?;
        if logon != TASK_LOGON_INTERACTIVE_TOKEN
            || level != TASK_RUNLEVEL_LUA
            || !same(&read(|b| principal.UserId(b))?, &account.qualified)
        {
            return Ok(false);
        }

        let mut enabled = VARIANT_BOOL::default();
        definition.Settings()?.Enabled(&raw mut enabled)?;
        if !enabled.as_bool() {
            return Ok(false);
        }

        let triggers = definition.Triggers()?;
        let mut count = 0;
        triggers.Count(&raw mut count)?;
        if count != 1 {
            return Ok(false);
        }
        let Ok(trigger) = triggers.get_Item(1)?.cast::<ILogonTrigger>() else {
            return Ok(false);
        };
        if !same(&read(|b| trigger.UserId(b))?, &account.qualified) {
            return Ok(false);
        }

        let actions = definition.Actions()?;
        actions.Count(&raw mut count)?;
        if count != 1 {
            return Ok(false);
        }
        let Ok(action) = actions.get_Item(1)?.cast::<IExecAction>() else {
            return Ok(false);
        };
        Ok(same(&read(|b| action.Path(b))?, exe) && read(|b| action.Arguments(b))? == ARGUMENTS)
    }
}

unsafe fn register(
    service: &ITaskService,
    folder: &ITaskFolder,
    path: &BSTR,
    exe: &str,
    dir: &str,
    account: &Account,
    mode: TASK_CREATION,
) -> Result<IRegisteredTask> {
    // COM is initialized on the calling thread. All interface handles and
    // out parameters remain live for the duration of each synchronous call.
    unsafe {
        let user = BSTR::from(account.qualified.as_str());
        let definition = service.NewTask(0)?;

        let info = definition.RegistrationInfo()?;
        info.SetAuthor(&BSTR::from(AUTHOR))?;
        info.SetDescription(&BSTR::from(format!(
            "Starts the herdr-core server in {}'s desktop session at logon.",
            account.qualified
        )))?;

        let principal = definition.Principal()?;
        principal.SetUserId(&user)?;
        principal.SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN)?;
        principal.SetRunLevel(TASK_RUNLEVEL_LUA)?;

        let settings = definition.Settings()?;
        settings.SetEnabled(VARIANT_TRUE)?;
        settings.SetAllowDemandStart(VARIANT_TRUE)?;
        settings.SetDisallowStartIfOnBatteries(VARIANT_FALSE)?;
        settings.SetStopIfGoingOnBatteries(VARIANT_FALSE)?;
        settings.SetExecutionTimeLimit(&BSTR::from("PT0S"))?;
        settings.SetMultipleInstances(TASK_INSTANCES_IGNORE_NEW)?;

        let trigger: ILogonTrigger = definition.Triggers()?.Create(TASK_TRIGGER_LOGON)?.cast()?;
        trigger.SetUserId(&user)?;

        let action: IExecAction = definition.Actions()?.Create(TASK_ACTION_EXEC)?.cast()?;
        action.SetPath(&BSTR::from(exe))?;
        action.SetArguments(&BSTR::from(ARGUMENTS))?;
        action.SetWorkingDirectory(&BSTR::from(dir))?;

        let empty = VARIANT::default();
        folder
            .RegisterTaskDefinition(
                path,
                &definition,
                mode.0,
                &VARIANT::from(account.qualified.as_str()),
                &empty,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &empty,
            )
            .wrap_err(format!("registering scheduled task \"{path}\""))
    }
}

unsafe fn start(task: &IRegisteredTask, name: &str, account: &Account) -> Result<()> {
    // COM is initialized on the calling thread. All interface handles and
    // out parameters remain live for the duration of each synchronous call.
    unsafe {
        if task.State()? == TASK_STATE_RUNNING {
            eprintln!("herdr-core server task \"{name}\" is already running");
            return Ok(());
        }
        match task.Run(&VARIANT::default()) {
            Ok(_) => {
                eprintln!(
                    "Requested Herdr Core startup in {}'s desktop session",
                    account.qualified
                );
                Ok(())
            }
            Err(err)
                if err.code() == SCHED_E_USER_NOT_LOGGED_ON
                    || err.code() == ERROR_REQUEST_REFUSED.to_hresult() =>
            {
                eprintln!(
                    "{} has no desktop session; herdr-core server will start at their next logon",
                    account.qualified
                );
                Ok(())
            }
            Err(err) => Err(err).wrap_err(format!("running scheduled task \"{name}\"")),
        }
    }
}

fn read(get: impl FnOnce(*mut BSTR) -> windows::core::Result<()>) -> Result<String> {
    let mut value = BSTR::new();
    get(&raw mut value)?;
    Ok(value.to_string())
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn is_missing(code: HRESULT) -> bool {
    code == ERROR_FILE_NOT_FOUND.to_hresult() || code == ERROR_PATH_NOT_FOUND.to_hresult()
}
