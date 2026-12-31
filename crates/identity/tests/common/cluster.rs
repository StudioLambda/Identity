//! A cluster of three nodes in one process, for tests of what several instances share.
//!
//! Each node has its own directory, its own ports from the operating system and its own
//! runtime. Dropping a runtime ends every task of its node at once, which is how a test
//! kills a node without a shutdown.

use std::time::Duration;

use identity::backup;
use identity::config;
use identity::server;
use identity::store;

/// The first administrator every node of the test cluster is told to create.
pub const BOOTSTRAP_EMAIL: &str = "first-admin@example.com";

/// The number of nodes in the test cluster.
const SIZE: u64 = 3;

/// The longest a helper waits for a node to start, to be ready or to stop.
const DEADLINE: Duration = Duration::from_secs(40);

/// How long a killed node gets to drop its tasks and free its ports.
const KILL_GRACE: Duration = Duration::from_secs(5);

/// Three nodes that form one cluster, and the directory that holds their data.
pub struct Cluster {
    /// The nodes, in the order of their ids: index 0 is node 1.
    pub nodes: Vec<Node>,

    /// Removed, with the data of every node, when the cluster is dropped.
    directory: super::TempDir,
}

/// Stops the nodes before their directory is removed.
impl Drop for Cluster {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A test on a cluster: its name and the function that runs it.
pub type Case = (&'static str, fn(&mut Cluster));

/// Makes the tests of one group, which share a cluster and take turns on it.
///
/// The cluster starts with the first test that runs and stops after the last one. The turns
/// have no order, so each test leaves the cluster as any other test of the group needs it.
pub fn group(cases: &[Case]) -> Vec<libtest_mimic::Trial> {
    let shared = std::sync::Arc::new(std::sync::Mutex::new(None));

    cases
        .iter()
        .map(|&(name, run)| {
            let shared = shared.clone();

            libtest_mimic::Trial::test(name, move || {
                // A test that panicked poisons the lock. The next one still gets the cluster,
                // but a cluster that could not start is not waited for again.
                let locked = shared.lock();
                let has_failed = locked.is_err();
                let mut cluster = locked.unwrap_or_else(std::sync::PoisonError::into_inner);

                assert!(
                    cluster.is_some() || !has_failed,
                    "the cluster of this group did not start"
                );

                run(cluster.get_or_insert_with(Cluster::start));

                Ok(())
            })
        })
        .collect()
}

/// One node of the test cluster: its settings, and what runs while it is up.
pub struct Node {
    /// The settings the node starts and restarts with.
    settings: config::Settings,

    /// The runtime and the store of the node, or `None` while it is stopped or killed.
    running: Option<Running>,
}

/// What a node holds while it runs.
struct Running {
    /// The runtime every task of the node lives on.
    runtime: tokio::runtime::Runtime,

    /// The store of the node.
    store: store::Store,
}

impl Cluster {
    /// Starts three nodes together, waits for a leader and applies the migrations.
    pub fn start() -> Self {
        let directory = super::TempDir::new();
        let members: Vec<config::Node> = (1..=SIZE).map(member).collect();

        let mut nodes: Vec<Node> = (1..=SIZE)
            .map(|id| Node::new(id, &members, &directory.path().join(format!("node-{id}"))))
            .collect();

        start_together(&mut nodes);

        Self { nodes, directory }
    }

    /// Stops every node, removes all three data directories and starts the nodes from a
    /// backup, as an operator who lost every volume does.
    pub fn restore(&mut self, source: &backup::Source) {
        self.stop();

        for node in &mut self.nodes {
            node.wipe();
            node.settings.restore = Some(source.clone());
        }

        start_together(&mut self.nodes);
    }

    /// Returns the directory the data of the nodes is in, one directory for each.
    pub fn path(&self) -> &std::path::Path {
        self.directory.path()
    }

    /// Returns the node with `id`, counted from 1.
    pub fn node(&mut self, id: usize) -> &mut Node {
        &mut self.nodes[id - 1]
    }

    /// Stops every running node without the drain a real shutdown has.
    pub fn stop(&mut self) {
        self.nodes.iter_mut().for_each(Node::kill);
    }
}

impl Node {
    /// Prepares a node that is not started yet.
    fn new(id: u64, members: &[config::Node], data_dir: &std::path::Path) -> Self {
        let mut cluster =
            config::Cluster::new(id, "a raft secret for tests", "a store secret for tests");

        for member in members {
            cluster = cluster.with_node(member.clone());
        }

        let cluster = cluster.with_drain(config::MIN_STORE_DRAIN);
        let settings = super::settings(data_dir)
            .cluster(cluster)
            .bootstrap_email(BOOTSTRAP_EMAIL)
            .build()
            .unwrap();

        Self {
            settings,
            running: None,
        }
    }

    /// Starts the node on its directory and applies the migrations, which waits for a leader.
    pub fn start(&mut self) {
        assert!(self.running.is_none(), "the node is already running");

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();

        let store = runtime.block_on(async {
            // Both wait for the other nodes, forever when one of them could not start.
            let opened = async {
                let store = store::Store::open(&self.settings).await.unwrap();

                store.migrate().await.unwrap();

                store
            };

            tokio::time::timeout(DEADLINE, opened)
                .await
                .expect("the node found no leader in time")
        });

        self.running = Some(Running { runtime, store });
    }

    /// Stops the node the way SIGTERM does: it drains, hands leadership over and closes.
    pub fn stop(&mut self) {
        let running = self.running.take().expect("the node is not running");

        running.runtime.block_on(running.store.close()).unwrap();
        running.runtime.shutdown_timeout(KILL_GRACE);
    }

    /// Ends every task of the node at once, with no shutdown, as a crash would.
    pub fn kill(&mut self) {
        if let Some(running) = self.running.take() {
            drop(running.store);
            running.runtime.shutdown_timeout(KILL_GRACE);

            // The log writer is a thread and not a task, so it outlives the runtime. It removes
            // the lock file last, which breaks a node that has already started again here.
            let lock = self.settings.data_dir.join("logs/lock.hql");

            super::poll("the log writer of the node to end", KILL_GRACE, || {
                (!lock.exists()).then_some(())
            });
        }
    }

    /// Removes everything the node has on disk. Only a stopped node can be wiped.
    pub fn wipe(&self) {
        assert!(self.running.is_none(), "a running node cannot be wiped");

        // The threads of a killed node can still write for a moment, so one try is not enough.
        super::poll(
            "the directory of the node to be removed",
            KILL_GRACE,
            || std::fs::remove_dir_all(&self.settings.data_dir).ok(),
        );
    }

    /// Changes the master key that the node has from its next start on.
    pub fn set_master_key(&mut self, master_key: config::MasterKey) {
        self.settings.master_key = master_key;
    }

    /// Returns the settings the node runs with.
    pub fn settings(&self) -> &config::Settings {
        &self.settings
    }

    /// Returns the store of the running node.
    pub fn store(&self) -> &store::Store {
        &self
            .running
            .as_ref()
            .expect("the node is not running")
            .store
    }

    /// Builds a router over the running node.
    pub fn router(&self) -> axum::Router {
        server::router(server::State::new(
            self.settings.clone(),
            self.store().clone(),
        ))
    }

    /// Runs a future on the runtime of the running node and returns its output.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.running
            .as_ref()
            .expect("the node is not running")
            .runtime
            .block_on(future)
    }

    /// Polls the readiness of the node until it is ready.
    pub fn wait_until_ready(&self) {
        super::poll("the node to be ready", DEADLINE, || {
            self.block_on(self.store().readiness()).ok()
        });
    }
}

/// Starts nodes at once and waits until each is ready. Node 1 waits for its peers before it
/// forms the cluster, so one after the other would never finish.
fn start_together(nodes: &mut [Node]) {
    std::thread::scope(|scope| {
        for node in nodes.iter_mut() {
            scope.spawn(|| node.start());
        }
    });

    nodes.iter().for_each(Node::wait_until_ready);
}

/// Returns the member line of node `id`, with two free loopback ports.
fn member(id: u64) -> config::Node {
    config::Node::new(id, free_address(), free_address())
}

/// Returns a loopback address whose port no other test takes.
fn free_address() -> String {
    format!("127.0.0.1:{}", super::free_port())
}
