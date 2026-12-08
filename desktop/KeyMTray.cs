using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace KeyM.Desktop;

/// <summary>系统托盘宿主：管理本机 KeyM Node 服务、一键锁定、锁屏自动锁定与自启设置。</summary>
internal sealed class KeyMTray : ApplicationContext
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string AppName = "KeyM";

    private readonly Control dispatcher = new();
    private readonly ContextMenuStrip menu = new();
    private readonly NotifyIcon tray;
    private readonly ToolStripMenuItem lockNow = new("立即锁定保险库");
    private readonly ToolStripMenuItem autoStart = new("登录 Windows 后静默启动");
    private readonly ToolStripMenuItem exit = new("退出");
    private readonly RegisteredWaitHandle activationRegistration;
    private readonly string startupCommand = $"\"{Application.ExecutablePath}\" --hidden";

    private Process? worker;
    private string? startupError;
    private bool ready;
    private bool unlocked;
    private bool openWhenReady;
    private bool quitting;

    public KeyMTray(WaitHandle activation, bool openConsole)
    {
        _ = dispatcher.Handle;
        openWhenReady = openConsole;

        var open = new ToolStripMenuItem("打开控制台", null, (_, _) => OpenConsole());
        lockNow.Click += (_, _) => Send("lock");
        autoStart.Click += (_, _) => ToggleStartup();
        exit.Click += (_, _) => Quit();

        menu.Items.AddRange([open, lockNow, new ToolStripSeparator(), autoStart, new ToolStripSeparator(), exit]);
        menu.Opening += (_, _) => ReadPreferences();

        tray = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = "KeyM · 启动中",
            ContextMenuStrip = menu,
            Visible = true
        };
        tray.DoubleClick += (_, _) => OpenConsole();

        activationRegistration = ThreadPool.RegisterWaitForSingleObject(
            activation, (_, _) => Dispatch(OpenConsole), null, Timeout.Infinite, false);

        SystemEvents.SessionEnding += OnSessionEnding;
        SystemEvents.SessionSwitch += OnSessionSwitch;

        ReadPreferences();
        StartWorker();
    }

    private void StartWorker()
    {
        string baseDirectory = AppContext.BaseDirectory;
        string appDirectory = Path.Combine(baseDirectory, "app");
        string node = Path.Combine(baseDirectory, "runtime", "node.exe");
        var info = new ProcessStartInfo(node)
        {
            WorkingDirectory = appDirectory,
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        info.ArgumentList.Add(Path.Combine(appDirectory, "src", "main.js"));
        info.ArgumentList.Add("--desktop");

        var process = new Process { StartInfo = info, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, args) =>
        {
            if (args.Data is { } message) Dispatch(() => OnMessage(process, message));
        };
        process.ErrorDataReceived += (_, args) =>
        {
            if (args.Data is { Length: > 0 } message && !message.StartsWith("(", StringComparison.Ordinal))
                Dispatch(() => { if (worker == process && !ready) startupError = message; });
        };
        process.Exited += (_, _) => Dispatch(() => OnWorkerExit(process));

        try
        {
            startupError = null;
            worker = process;
            process.Start();
            process.StandardInput.AutoFlush = true;
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            worker = null;
            process.Dispose();
            ShowFailure("无法启动本机 KeyM 服务，请检查发布目录中的 app 和 runtime 文件。");
        }
        UpdateMenu();
    }

    private void OpenConsole()
    {
        if (quitting) return;
        if (ready) { Send("open"); return; }
        openWhenReady = true;
        if (worker is null) StartWorker();
    }

    private bool Send(string command)
    {
        if (worker is null || worker.HasExited) return false;
        try { worker.StandardInput.WriteLine(command); return true; }
        catch (IOException) { ShowFailure("本机服务连接已关闭。"); return false; }
    }

    private void OnMessage(Process process, string line)
    {
        if (worker != process) return;
        JsonDocument message;
        try { message = JsonDocument.Parse(line); }
        catch (JsonException) { return; }
        using (message)
        {
            JsonElement data = message.RootElement;
            if (data.ValueKind != JsonValueKind.Object || !data.TryGetProperty("type", out var kind)) return;
            switch (kind.GetString())
            {
                case "ready":
                    ready = true;
                    unlocked = data.TryGetProperty("unlocked", out var u) && u.GetBoolean();
                    if (openWhenReady && !quitting)
                    {
                        openWhenReady = false;
                        Send("open");
                    }
                    break;
                case "lock":
                    unlocked = data.TryGetProperty("unlocked", out var stateProp) && stateProp.GetBoolean();
                    break;
                case "console":
                    if (!quitting) OpenInBrowser(data.GetProperty("url").GetString());
                    break;
            }
        }
        UpdateMenu();
    }

    private void OpenInBrowser(string? url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var address) || address.Scheme != "http" || address.Host != "127.0.0.1") return;
        try { Process.Start(new ProcessStartInfo(address.AbsoluteUri) { UseShellExecute = true }); }
        catch (System.ComponentModel.Win32Exception) { ShowFailure("无法打开 Windows 默认浏览器。"); }
    }

    private void OnWorkerExit(Process process)
    {
        if (worker != process) return;
        worker = null;
        ready = false;
        unlocked = false;
        process.Dispose();
        if (quitting) ExitThread();
        else
        {
            ShowFailure(startupError ?? "本机服务已退出，可双击托盘重新启动。");
            UpdateMenu();
        }
    }

    private void OnSessionSwitch(object? sender, SessionSwitchEventArgs e)
    {
        // Windows 锁屏时自动锁定保险库，清零内存中的密钥
        if (e.Reason == SessionSwitchReason.SessionLock)
        {
            Dispatch(() => { if (ready) Send("lock"); });
        }
    }

    private void OnSessionEnding(object? sender, SessionEndingEventArgs e) => Dispatch(Quit);

    private void Quit()
    {
        if (quitting) return;
        quitting = true;
        UpdateMenu();
        if (worker is null || worker.HasExited) { ExitThread(); return; }
        if (!Send("exit"))
        {
            try { worker.StandardInput.Close(); } catch (IOException) { }
            if (worker.HasExited) ExitThread();
        }
    }

    private void UpdateMenu()
    {
        lockNow.Enabled = ready && unlocked && !quitting;
        exit.Enabled = !quitting;
        tray.Text = quitting
            ? "KeyM · 正在退出"
            : !ready
                ? "KeyM · 服务未就绪"
                : unlocked
                    ? "KeyM · 保险库已解锁"
                    : "KeyM · 保险库已锁定";
    }

    private void ReadPreferences()
    {
        using var startup = Registry.CurrentUser.OpenSubKey(RunKey);
        autoStart.Checked = string.Equals(startup?.GetValue(AppName) as string, startupCommand, StringComparison.OrdinalIgnoreCase);
    }

    private void ToggleStartup()
    {
        try
        {
            using var startup = Registry.CurrentUser.CreateSubKey(RunKey);
            if (autoStart.Checked) startup.DeleteValue(AppName, false);
            else startup.SetValue(AppName, startupCommand, RegistryValueKind.String);
            ReadPreferences();
        }
        catch (Exception error) when (error is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            ShowFailure("无法保存开机自启设置。");
        }
    }

    private void ShowFailure(string text) => tray.ShowBalloonTip(4500, "KeyM", text, ToolTipIcon.Warning);

    private void Dispatch(Action action)
    {
        if (!dispatcher.IsDisposed) dispatcher.BeginInvoke(action);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            SystemEvents.SessionEnding -= OnSessionEnding;
            SystemEvents.SessionSwitch -= OnSessionSwitch;
            activationRegistration.Unregister(null);
            tray.Visible = false;
            tray.Dispose();
            menu.Dispose();
            dispatcher.Dispose();
            worker?.Dispose();
        }
        base.Dispose(disposing);
    }
}

