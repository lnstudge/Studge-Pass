import type { Meta, StoryObj } from "@storybook/react-vite";
import {
  AppFrame,
  DetailPane,
  HeroCard,
  IconButton,
  Input,
  SideMenu,
  VaultListRow,
} from "../src/index";
import logoDarkUrl from "../brand/monochrome/logo-dark.svg";
import logoLightUrl from "../brand/monochrome/logo-light.svg";
import {
  Download,
  HeartPulse,
  LifeBuoy,
  MonitorSmartphone,
  Plus,
  Search,
  Settings,
  Users,
  Vault as VaultIcon,
  WandSparkles,
} from "lucide-react";

// Part L: the desktop app frame + vault screen, DEMO data only. The desktop
// app (desktop/src/App.tsx) composes the same AppFrame/SideMenu/DetailPane
// components with real vault data; this story renders them with sample data
// for visual comparison against the figma export (desktop/VaultList__vault).
// No site icons: monogram avatars only. No scores: list data has none.

const meta = {
  title: "DesktopFrame",
  parameters: { layout: "fullscreen" },
} satisfies Meta;
export default meta;

const navItems = [
  { id: "vault", label: "Vault", icon: <VaultIcon size={20} /> },
  { id: "generator", label: "Generator", icon: <WandSparkles size={20} /> },
  { id: "health", label: "Vault health", icon: <HeartPulse size={20} /> },
  { id: "devices", label: "Devices", icon: <MonitorSmartphone size={20} /> },
  { id: "share", label: "Share", icon: <Users size={20} /> },
  { id: "recovery", label: "Recovery", icon: <LifeBuoy size={20} /> },
  { id: "import", label: "Import", icon: <Download size={20} /> },
  { id: "settings", label: "Settings", icon: <Settings size={20} /> },
];

const demoItems = [
  { id: "1", kind: "login", title: "GitHub", favourite: true },
  { id: "2", kind: "login", title: "Google", favourite: false },
  { id: "3", kind: "login", title: "Figma", favourite: false },
  { id: "4", kind: "login", title: "Slack", favourite: false },
  { id: "5", kind: "note", title: "Wifi words", favourite: false },
];

function Logo() {
  return (
    <>
      <img className="sd-logo-light" src={logoLightUrl} alt="Studge Pass" />
      <img className="sd-logo-dark" src={logoDarkUrl} alt="Studge Pass" />
    </>
  );
}

function sideMenu(current: string) {
  return (
    <SideMenu
      logo={<Logo />}
      label="Sections"
      items={navItems.map((item) => ({
        ...item,
        current: item.id === current,
        onClick: () => {},
      }))}
      footer={<span className="sd-muted" style={{ fontSize: 13 }}>Demo data</span>}
    />
  );
}

function middleColumn(selectedId: string | null) {
  // Same split as the app (desktop/src/lib/state.ts vaultRows): the first
  // favourite is the hero card and is NOT repeated in the list below.
  const featured = demoItems.find((item) => item.favourite) ?? null;
  const rows = featured ? demoItems.filter((item) => item.id !== featured.id) : demoItems;
  return (
    <div className="sd-stack">
      <div className="sd-row">
        {/* Same search field as the app: magnifier inside the field. */}
        <div className="sd-input-icon">
          <Search size={16} aria-hidden="true" />
          <Input aria-label="Search your vault" placeholder="Search your vault" />
        </div>
        <IconButton label="Add item">
          <Plus size={18} />
        </IconButton>
      </div>
      {featured && (
        <HeroCard
          title={featured.title}
          favourite
          dots={featured.kind === "login"}
          dotsLabel="Password hidden"
          pinnedLabel="Pinned"
          onOpen={() => {}}
        />
      )}
      <div role="list" aria-label="Vault" className="sd-list">
        {rows.map((item) => (
          <div role="listitem" key={item.id}>
            <VaultListRow
              title={item.title}
              subtitle={item.kind === "login" ? "Login" : "Secure note"}
              selected={item.id === selectedId}
              dots={item.kind === "login"}
              dotsLabel="Password hidden"
              onClick={() => {}}
            />
          </div>
        ))}
      </div>
    </div>
  );
}

const demoFields = [
  { name: "username", label: "Username", secret: false, value: "@alexchen" },
  { name: "password", label: "Password", secret: true, value: null },
];

const detailLabels = {
  back: "Back",
  edit: "Edit",
  editFull: "Edit login",
  delete: "Delete",
  reveal: "Reveal",
  hide: "Hide",
  copy: "Copy",
  copySecret: "Copy password",
  oneTimeCode: "One-time code",
  website: "Website",
  urls: "URLs",
  hidden: "Password hidden",
  codeHidden: "One-time code hidden",
};

function detailColumn() {
  return (
    <DetailPane
      title="GitHub"
      subtitle="@alexchen"
      fields={demoFields}
      urls={["github.com"]}
      hasTotp
      totp={null}
      revealed={null}
      onReveal={() => {}}
      onCopy={() => {}}
      onTotp={() => {}}
      onEdit={() => {}}
      onDelete={() => {}}
      onBack={() => {}}
      labels={detailLabels}
    />
  );
}

function emptyDetail() {
  return <p className="sd-muted">Select an item to see its details.</p>;
}

export const Vault: StoryObj = {
  render: () => (
    <AppFrame
      side={sideMenu("vault")}
      main={middleColumn(null)}
      detail={emptyDetail()}
      detailOpen={false}
      mainLabel="Vault list"
      detailLabel="Item details"
    />
  ),
};

export const VaultDetail: StoryObj = {
  render: () => (
    <AppFrame
      side={sideMenu("vault")}
      main={middleColumn("1")}
      detail={detailColumn()}
      detailOpen
      mainLabel="Vault list"
      detailLabel="Item details"
    />
  ),
};
