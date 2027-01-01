plugin_toolkit::instrument::bootstrap!();

use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    use unraid::docker_adopt::privileged;
    if std::env::args().nth(1).as_deref() == Some(privileged::PRIVILEGED_FLAG) {
        let mut input = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
        let reply = plugin_toolkit::reactor::block_on(privileged::serve_one(&input));
        println!("{}", plugin_toolkit::serde_json::to_string(&reply)?);
        std::process::exit(if reply.ok { 0 } else { 1 });
    }
    PluginServer::named("unraid", plugin_toolkit::plugin_version!())
        .tools(["unraid."])
        .instance_config::<unraid::instance::UnraidInstance>()
        .topology(unraid::topology::UnraidTopology)
        .unit(unraid::unit_provider::UnraidUnitProvider)
        .diagnostics(unraid::registration::UnraidDiagnostics)
        .ups(unraid::registration::UnraidUps)
        .permissions(unraid::permissions::UnraidPermissions)
        .storage(unraid::exports::UnraidExports)
        .backend(
            unraid::registration::backup_backend_def(),
            Box::new(unraid::registration::backup_dispatcher),
        )
        .serve()
}
