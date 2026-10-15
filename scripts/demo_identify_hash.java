// Read-only helper for `demo-identify`: SHA-256 of named resources found on a classpath, without
// extracting or writing anything. Run inside the demo host container by `docker exec -i ... java
// --source 25 /dev/stdin <comma-separated resources> <classpath entry>...`.
// Output lines (tab separated): HIT entry resource sha256 | ABSENT_ENTRY entry | UNREADABLE entry
// reason | EXAMINED count. These are file hashes at the classpath entries, not a class-loader probe.
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class Hash {
    public static void main(String[] args) throws Exception {
        String[] resources = args[0].split(",");
        int examined = 0;
        for (int i = 1; i < args.length; i++) {
            String entry = args[i];
            examined++;
            Path path = Path.of(entry);
            try {
                if (Files.isDirectory(path)) {
                    for (String resource : resources) {
                        Path file = path.resolve(resource);
                        if (Files.isRegularFile(file)) {
                            try (InputStream in = Files.newInputStream(file)) {
                                System.out.println("HIT\t" + entry + "\t" + resource + "\t" + digest(in));
                            }
                        }
                    }
                } else if (Files.isRegularFile(path)) {
                    try (ZipFile zip = new ZipFile(path.toFile())) {
                        for (String resource : resources) {
                            ZipEntry found = zip.getEntry(resource);
                            if (found != null) {
                                try (InputStream in = zip.getInputStream(found)) {
                                    System.out.println("HIT\t" + entry + "\t" + resource + "\t" + digest(in));
                                }
                            }
                        }
                    }
                } else {
                    System.out.println("ABSENT_ENTRY\t" + entry);
                }
            } catch (Exception e) {
                System.out.println("UNREADABLE\t" + entry + "\t" + e.getClass().getSimpleName());
            }
        }
        System.out.println("EXAMINED\t" + examined);
    }

    private static String digest(InputStream in) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[8192];
        for (int n; (n = in.read(buffer)) > 0; ) {
            sha.update(buffer, 0, n);
        }
        return HexFormat.of().formatHex(sha.digest());
    }
}
