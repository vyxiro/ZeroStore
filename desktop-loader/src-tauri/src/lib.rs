pub mod commands;
pub mod relay;
pub mod state;

use state::DesktopAppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = DesktopAppState::initialize().expect("Failed initializing ZeroLoader state");

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            commands::get_diagnostics,
            commands::list_devices,
            commands::reveal_developer_mode,
            commands::get_auth_state,
            commands::list_saved_accounts,
            commands::switch_account,
            commands::remove_saved_account,
            commands::get_saved_password,
            commands::refresh_anisette_health,
            commands::sign_in,
            commands::request_trusted_device_2fa,
            commands::request_sms_2fa,
            commands::submit_2fa,
            commands::repair_session,
            commands::reset_anisette_state,
            commands::list_teams,
            commands::select_team,
            commands::inspect_ipa,
            commands::sideload_ipa,
            commands::bootstrap_zerostore,
            commands::list_certificates,
            commands::get_cert_status,
            commands::get_cert_lock,
            commands::set_cert_lock,
            commands::import_signing_p12,
            commands::revoke_certificate,
            commands::export_signing_identity,
            commands::import_signing_identity,
            commands::list_app_ids,
            commands::delete_app_id,
            commands::start_lan_relay,
            commands::stop_lan_relay,
            commands::get_lan_relay_status,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ZeroLoader application");
}
