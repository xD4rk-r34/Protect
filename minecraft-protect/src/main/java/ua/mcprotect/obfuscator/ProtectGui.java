package ua.mcprotect.obfuscator;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.TransferHandler;
import javax.swing.UIManager;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.plaf.FontUIResource;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.datatransfer.DataFlavor;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.ExecutionException;

/** Small desktop front end for the checked JAR transformation used by the CLI. */
public final class ProtectGui {
    private static final String UI_FONT = "Jost*";
    private static final String MEDIUM_FONT = "Jost* Medium";
    private static final Color BACKGROUND = new Color(19, 22, 28);
    private static final Color PANEL = new Color(29, 34, 43);
    private static final Color FIELD = new Color(15, 18, 23);
    private static final Color TEXT = new Color(232, 237, 244);
    private static final Color MUTED = new Color(157, 168, 183);
    private static final Color ACCENT = new Color(79, 154, 255);

    private final JFrame frame = new JFrame("Minecraft Protect");
    private final JTextField inputField = new JTextField();
    private final JTextField outputField = new JTextField();
    private final JTextField mapField = new JTextField();
    private final JTextArea logArea = new JTextArea();
    private final JLabel statusLabel = new JLabel("Drop a JAR here or use Browse.");
    private final JButton protectButton = new JButton("Protect JAR");
    private final JButton inputBrowseButton = new JButton("Browse…");
    private final JButton outputBrowseButton = new JButton("Save as…");
    private final JButton mapBrowseButton = new JButton("Browse…");

    private ProtectGui() {
        configureLookAndFeel();
        buildWindow();
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            ProtectGui app = new ProtectGui();
            WelcomeIntro.show(app::show);
        });
    }

    private static void configureLookAndFeel() {
        try {
            for (UIManager.LookAndFeelInfo info : UIManager.getInstalledLookAndFeels()) {
                if ("Nimbus".equals(info.getName())) {
                    UIManager.setLookAndFeel(info.getClassName());
                    break;
                }
            }
        } catch (ReflectiveOperationException | javax.swing.UnsupportedLookAndFeelException ignored) {
            // Swing's platform default is still usable when Nimbus is unavailable.
        }
        registerFont("/fonts/jost-book.ttf");
        registerFont("/fonts/jost-medium.ttf");
        registerFont("/fonts/inter-light.ttf");
        FontUIResource uiFont = new FontUIResource(interfaceFont(Font.PLAIN, 13f));
        UIManager.put("defaultFont", uiFont);
        UIManager.put("Label.font", uiFont);
        UIManager.put("Button.font", uiFont);
        UIManager.put("TextField.font", uiFont);
        UIManager.put("TextArea.font", uiFont);
        UIManager.put("OptionPane.messageFont", uiFont);
        UIManager.put("OptionPane.buttonFont", uiFont);
    }

    private static void registerFont(String resource) {
        try (InputStream stream = ProtectGui.class.getResourceAsStream(resource)) {
            if (stream != null) {
                Font font = Font.createFont(Font.TRUETYPE_FONT, stream);
                GraphicsEnvironment.getLocalGraphicsEnvironment().registerFont(font);
            }
        } catch (Exception ignored) {
            // Keep the platform font if a bundled font cannot be loaded.
        }
    }

    static Font interfaceFont(int style, float size) {
        float readableSize = size <= 14f ? size * 1.14f : size;
        String family = style == Font.BOLD ? MEDIUM_FONT : UI_FONT;
        return new Font(family, Font.PLAIN, Math.round(readableSize));
    }

    static Font codeFont(int style, float size) {
        return interfaceFont(style, size);
    }

    static Font displayFont(float size) {
        return interfaceFont(Font.PLAIN, size);
    }

    static Font greetingFont(float size) {
        return new Font("Segoe UI Light", Font.PLAIN, Math.round(size));
    }

    static Font helloFont(float size) {
        try (InputStream stream = ProtectGui.class.getResourceAsStream("/fonts/inter-light.ttf")) {
            if (stream != null) {
                return Font.createFont(Font.TRUETYPE_FONT, stream).deriveFont(size);
            }
        } catch (Exception ignored) {
            // Fall back to the existing light system face if the bundled font is unavailable.
        }
        return greetingFont(size);
    }

    private void buildWindow() {
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setMinimumSize(new Dimension(760, 560));
        frame.setSize(860, 650);
        frame.setLocationByPlatform(true);

        JPanel root = new JPanel(new BorderLayout(0, 18));
        root.setBackground(BACKGROUND);
        root.setBorder(BorderFactory.createEmptyBorder(24, 28, 22, 28));

        JLabel title = new JLabel("Minecraft Protect");
        title.setForeground(TEXT);
        title.setFont(displayFont(32f));
        JLabel subtitle = new JLabel("Rename code in a Minecraft JAR. Resource files are copied unchanged.");
        subtitle.setForeground(MUTED);
        subtitle.setBorder(BorderFactory.createEmptyBorder(7, 0, 0, 0));

        JPanel heading = new JPanel(new BorderLayout());
        heading.setOpaque(false);
        heading.add(title, BorderLayout.NORTH);
        heading.add(subtitle, BorderLayout.SOUTH);
        root.add(heading, BorderLayout.NORTH);

        JPanel content = new JPanel(new BorderLayout(0, 14));
        content.setOpaque(false);
        JPanel card = new JPanel(new GridBagLayout());
        card.setBackground(PANEL);
        card.setBorder(BorderFactory.createEmptyBorder(18, 18, 18, 18));
        addFileRow(card, 0, "Input JAR", inputField, inputBrowseButton);
        addFileRow(card, 1, "Output JAR", outputField, outputBrowseButton);
        addFileRow(card, 2, "Name map", mapField, mapBrowseButton);

        JPanel dropArea = new JPanel(new BorderLayout(0, 8));
        dropArea.setBackground(FIELD);
        dropArea.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(62, 75, 92)),
                BorderFactory.createEmptyBorder(18, 16, 18, 16)));
        JLabel dropTitle = new JLabel("Drop a JAR here.", SwingConstants.CENTER);
        dropTitle.setForeground(TEXT);
        dropTitle.setFont(dropTitle.getFont().deriveFont(Font.BOLD, 16f));
        JLabel dropHint = new JLabel("Textures and other resources are copied unchanged.", SwingConstants.CENTER);
        dropHint.setForeground(MUTED);
        dropArea.add(dropTitle, BorderLayout.CENTER);
        dropArea.add(dropHint, BorderLayout.SOUTH);
        installJarDrop(dropArea);
        installJarDrop(inputField);

        content.add(card, BorderLayout.NORTH);
        content.add(dropArea, BorderLayout.CENTER);
        root.add(content, BorderLayout.CENTER);

        logArea.setEditable(false);
        logArea.setLineWrap(true);
        logArea.setWrapStyleWord(true);
        logArea.setBackground(FIELD);
        logArea.setForeground(MUTED);
        logArea.setFont(codeFont(Font.PLAIN, 11f));
        logArea.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
        JScrollPane logScroll = new JScrollPane(logArea);
        logScroll.setBorder(BorderFactory.createLineBorder(new Color(49, 58, 70)));
        logScroll.setPreferredSize(new Dimension(0, 112));

        statusLabel.setForeground(MUTED);
        JPanel footer = new JPanel(new BorderLayout(0, 10));
        footer.setOpaque(false);
        footer.add(logScroll, BorderLayout.CENTER);
        JPanel actions = new JPanel(new BorderLayout());
        actions.setOpaque(false);
        actions.add(statusLabel, BorderLayout.CENTER);
        JPanel buttonWrap = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        buttonWrap.setOpaque(false);
        protectButton.setBackground(ACCENT);
        protectButton.setForeground(Color.WHITE);
        protectButton.setFocusPainted(false);
        protectButton.setBorder(BorderFactory.createEmptyBorder(11, 18, 11, 18));
        buttonWrap.add(protectButton);
        actions.add(buttonWrap, BorderLayout.EAST);
        footer.add(actions, BorderLayout.SOUTH);
        root.add(footer, BorderLayout.SOUTH);

        inputBrowseButton.addActionListener(event -> chooseInput());
        outputBrowseButton.addActionListener(event -> chooseOutput());
        mapBrowseButton.addActionListener(event -> chooseMap());
        protectButton.addActionListener(event -> startProtection());
        frame.setContentPane(root);
    }

    private void addFileRow(JPanel panel, int row, String labelText, JTextField field, JButton browseButton) {
        GridBagConstraints constraints = new GridBagConstraints();
        constraints.insets = new Insets(row == 0 ? 0 : 13, 0, 0, 10);
        constraints.gridx = 0;
        constraints.gridy = row;
        constraints.anchor = GridBagConstraints.WEST;
        JLabel label = new JLabel(labelText);
        label.setForeground(TEXT);
        panel.add(label, constraints);

        field.setBackground(FIELD);
        field.setForeground(TEXT);
        field.setCaretColor(TEXT);
        field.setFont(codeFont(Font.PLAIN, 12f));
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(54, 64, 78)),
                BorderFactory.createEmptyBorder(8, 9, 8, 9)));
        constraints.gridx = 1;
        constraints.weightx = 1;
        constraints.fill = GridBagConstraints.HORIZONTAL;
        constraints.insets = new Insets(row == 0 ? 0 : 13, 0, 0, 9);
        panel.add(field, constraints);

        browseButton.setFocusPainted(false);
        constraints.gridx = 2;
        constraints.weightx = 0;
        constraints.fill = GridBagConstraints.NONE;
        constraints.insets = new Insets(row == 0 ? 0 : 13, 0, 0, 0);
        panel.add(browseButton, constraints);
    }

    private void installJarDrop(JComponent component) {
        component.setTransferHandler(new TransferHandler() {
            @Override
            public boolean canImport(TransferSupport support) {
                return protectButton.isEnabled()
                        && support.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
            }

            @Override
            @SuppressWarnings("unchecked")
            public boolean importData(TransferSupport support) {
                if (!canImport(support)) {
                    return false;
                }
                try {
                    List<File> files = (List<File>) support.getTransferable()
                            .getTransferData(DataFlavor.javaFileListFlavor);
                    if (files.isEmpty()) {
                        return false;
                    }
                    setInput(Path.of(files.get(0).toURI()));
                    return true;
                } catch (Exception error) {
                    showError("Could not open the dropped file", error);
                    return false;
                }
            }
        });
    }

    private void chooseInput() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Choose a Minecraft JAR");
        chooser.setFileFilter(new FileNameExtensionFilter("Java archive (*.jar)", "jar"));
        if (chooser.showOpenDialog(frame) == JFileChooser.APPROVE_OPTION) {
            setInput(chooser.getSelectedFile().toPath());
        }
    }

    private void setInput(Path input) {
        if (!input.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) {
            statusLabel.setText("Select a file with the .jar extension.");
            return;
        }
        Path absolute = input.toAbsolutePath().normalize();
        inputField.setText(absolute.toString());
        String fileName = absolute.getFileName().toString();
        String stem = fileName.substring(0, fileName.length() - 4);
        outputField.setText(absolute.resolveSibling(stem + "-protected.jar").toString());
        String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        Path privateMaps = Path.of(System.getProperty("user.home"), ".minecraft-protect", "maps");
        mapField.setText(privateMaps.resolve(stem + "-" + timestamp + ".map").toString());
        statusLabel.setText("JAR selected. Check the output and name-map paths.");
    }

    private void chooseOutput() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save the protected JAR as");
        chooser.setFileFilter(new FileNameExtensionFilter("Java archive (*.jar)", "jar"));
        if (!outputField.getText().isBlank()) {
            chooser.setSelectedFile(Path.of(outputField.getText()).toFile());
        }
        if (chooser.showSaveDialog(frame) == JFileChooser.APPROVE_OPTION) {
            Path selected = chooser.getSelectedFile().toPath();
            if (!selected.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) {
                selected = Path.of(selected.toString() + ".jar");
            }
            outputField.setText(selected.toAbsolutePath().normalize().toString());
        }
    }

    private void chooseMap() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Choose where to save the name map");
        chooser.setFileFilter(new FileNameExtensionFilter("Protect mapping (*.map)", "map"));
        if (!mapField.getText().isBlank()) {
            chooser.setSelectedFile(Path.of(mapField.getText()).toFile());
        }
        if (chooser.showSaveDialog(frame) == JFileChooser.APPROVE_OPTION) {
            Path selected = chooser.getSelectedFile().toPath();
            if (!selected.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".map")) {
                selected = Path.of(selected.toString() + ".map");
            }
            mapField.setText(selected.toAbsolutePath().normalize().toString());
        }
    }

    private void startProtection() {
        final Path input;
        final Path output;
        final Path mapping;
        try {
            input = Path.of(inputField.getText()).toRealPath();
            output = Path.of(outputField.getText()).toAbsolutePath().normalize();
            mapping = Path.of(mapField.getText()).toAbsolutePath().normalize();
            if (!Files.isRegularFile(input) || !input.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) {
                throw new IllegalArgumentException("Select an existing JAR file.");
            }
            if (output.equals(mapping) || input.equals(output) || input.equals(mapping)) {
                throw new IllegalArgumentException("Input JAR, output JAR, and name map must be different files.");
            }
            if (Files.exists(output) || Files.exists(mapping)) {
                throw new IllegalArgumentException("The output JAR or name map already exists. Choose a new path.");
            }
        } catch (Exception error) {
            showError("Check the file paths", error);
            return;
        }

        setBusy(true);
        logArea.setText("");
        statusLabel.setText("Obfuscating and checking classes…");
        new SwingWorker<MinecraftObfuscator.Result, Void>() {
            @Override
            protected MinecraftObfuscator.Result doInBackground() throws Exception {
                return new MinecraftObfuscator().protect(input, output, mapping, null);
            }

            @Override
            protected void done() {
                setBusy(false);
                try {
                    MinecraftObfuscator.Result result = get();
                    logArea.setText("Classes processed: " + result.classes()
                            + "\nClasses checked: " + result.verifiedClasses()
                            + "\nRenamed classes / methods / fields: " + result.renamedClasses() + " / "
                            + result.renamedMethods() + " / " + result.renamedFields()
                            + "\nEncrypted strings: " + result.encryptedStrings()
                            + "\nResources checked byte-for-byte: " + result.preservedResources()
                            + "\nNested JARs copied without changes: " + result.nestedJars()
                            + "\n\nOutput: " + output
                            + "\nName map: " + mapping);
                    statusLabel.setText("Done. The output JAR passed validation.");
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    showError("Processing was interrupted", interrupted);
                } catch (ExecutionException error) {
                    showError("Obfuscation failed", error.getCause() == null ? error : error.getCause());
                }
            }
        }.execute();
    }

    private void setBusy(boolean busy) {
        protectButton.setEnabled(!busy);
        inputBrowseButton.setEnabled(!busy);
        outputBrowseButton.setEnabled(!busy);
        mapBrowseButton.setEnabled(!busy);
        inputField.setEnabled(!busy);
        outputField.setEnabled(!busy);
        mapField.setEnabled(!busy);
    }

    private void showError(String title, Throwable error) {
        String message = error.getMessage() == null ? error.getClass().getSimpleName() : error.getMessage();
        statusLabel.setText(title + ": " + message);
        logArea.setText(title + "\n" + message);
    }

    private void show() {
        frame.setVisible(true);
    }
}
