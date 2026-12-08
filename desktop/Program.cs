using System.Security.Cryptography;
using System.Text;

namespace KeyM.Desktop;

internal static class Program
{
    /// <summary>启动当前用户的 KeyM 托盘实例；重复双击直接唤醒控制台。</summary>
    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        bool hidden = args.Contains("--hidden", StringComparer.Ordinal);
        string? configuredData = Environment.GetEnvironmentVariable("KEYM_DATA");
        string dataDirectory = string.IsNullOrWhiteSpace(configuredData)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KeyM")
            : configuredData;
        string identity = Path.GetFullPath(dataDirectory).ToUpperInvariant();
        string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)));
        string instanceName = $@"Local\KeyM-{key}";

        using var instance = new Mutex(true, instanceName, out bool created);
        using var activation = new EventWaitHandle(false, EventResetMode.AutoReset, instanceName + "-Open");
        if (!created)
        {
            if (!hidden) activation.Set();
            return;
        }

        using var tray = new KeyMTray(activation, openConsole: !hidden);
        Application.Run(tray);
    }
}
