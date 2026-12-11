import type { Destination } from "@dokploy/server/services/destination";
import {
	getRcloneFlags,
	getS3Credentials,
} from "@dokploy/server/utils/backups/utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
	createDestination: vi.fn(),
	findDestinationById: vi.fn(),
	updateDestinationById: vi.fn(),
	execAsync: vi.fn(),
	execAsyncRemote: vi.fn(),
	findMany: vi.fn(),
}));

vi.mock("@dokploy/server/services/sensitive-action", () => ({
	isSensitiveActionAllowed: vi.fn(async () => true),
	SENSITIVE_VERIFICATION_REQUIRED: "SENSITIVE_VERIFICATION_REQUIRED",
}));
vi.mock("@dokploy/server/services/permission", () => ({
	checkPermission: vi.fn(async () => undefined),
}));
vi.mock("@dokploy/server/lib/auth", () => ({ validateRequest: vi.fn() }));
vi.mock("@dokploy/server/db", () => ({
	db: { query: { destinations: { findMany: mocks.findMany } } },
}));
vi.mock("@dokploy/server", () => ({
	IS_CLOUD: false,
	assertServerAccess: vi.fn(),
	createDestination: mocks.createDestination,
	execAsync: mocks.execAsync,
	execAsyncRemote: mocks.execAsyncRemote,
	findDestinationById: mocks.findDestinationById,
	removeDestinationById: vi.fn(),
	updateDestinationById: mocks.updateDestinationById,
}));
vi.mock("@/server/api/utils/audit", () => ({
	audit: vi.fn(async () => undefined),
}));

const { destinationRouter } = await import("@/server/api/routers/destination");

const caller = destinationRouter.createCaller({
	session: { activeOrganizationId: "org-a" },
	user: { id: "user-1", role: "owner" },
} as never);

const makeDestination = (overrides: Partial<Destination> = {}): Destination =>
	({
		destinationId: "dest-1",
		organizationId: "org-a",
		name: "aws-role-dest",
		provider: "AWS",
		accessKey: "",
		secretAccessKey: "",
		bucket: "my-backups",
		region: "us-east-1",
		endpoint: "",
		additionalFlags: [],
		encryptionEnabled: false,
		encryptionKey: null,
		createdAt: new Date(),
		...overrides,
	}) as Destination;

beforeEach(() => {
	vi.clearAllMocks();
	mocks.createDestination.mockResolvedValue(makeDestination());
	mocks.findDestinationById.mockResolvedValue(makeDestination());
	mocks.updateDestinationById.mockResolvedValue(makeDestination());
	mocks.execAsync.mockResolvedValue({ stdout: "", stderr: "" });
});

describe("getS3Credentials", () => {
	it("uses --s3-env-auth=true when accessKey and secretAccessKey are empty", () => {
		const flags = getS3Credentials(makeDestination());
		expect(flags).toEqual([
			"--s3-provider=AWS",
			"--s3-env-auth=true",
			"--s3-region=us-east-1",
			"--s3-no-check-bucket",
			"--s3-force-path-style",
		]);
		expect(flags.join(" ")).not.toContain("--s3-access-key-id");
		expect(flags.join(" ")).not.toContain("--s3-secret-access-key");
		expect(flags.join(" ")).not.toContain("--s3-endpoint");
	});

	it("uses --s3-env-auth=true when keys contain only whitespace", () => {
		const flags = getS3Credentials(
			makeDestination({ accessKey: "   ", secretAccessKey: "\t" }),
		);
		expect(flags).toContain("--s3-env-auth=true");
		expect(flags.join(" ")).not.toContain("--s3-access-key-id");
		expect(flags.join(" ")).not.toContain("--s3-secret-access-key");
	});

	it("uses static key flags when both accessKey and secretAccessKey are provided", () => {
		const flags = getS3Credentials(
			makeDestination({
				accessKey: "AKIAEXAMPLE",
				secretAccessKey: "SECRETEXAMPLE",
				endpoint: "https://s3.us-east-1.amazonaws.com",
			}),
		);
		expect(flags).toContain("--s3-access-key-id=AKIAEXAMPLE");
		expect(flags).toContain("--s3-secret-access-key=SECRETEXAMPLE");
		expect(flags.map((f) => f.replace(/\\/g, ""))).toContain(
			"--s3-endpoint=https://s3.us-east-1.amazonaws.com",
		);
		expect(flags).not.toContain("--s3-env-auth=true");
	});

	it("throws when only one of accessKey or secretAccessKey is provided", () => {
		expect(() =>
			getS3Credentials(
				makeDestination({ accessKey: "AKIAEXAMPLE", secretAccessKey: "" }),
			),
		).toThrow(
			"Both Access Key ID and Secret Access Key must be provided together",
		);
		expect(() =>
			getS3Credentials(
				makeDestination({ accessKey: "", secretAccessKey: "SECRETEXAMPLE" }),
			),
		).toThrow(
			"Both Access Key ID and Secret Access Key must be provided together",
		);
	});

	it("supports encrypted backups with IAM role destinations", () => {
		const flags = getRcloneFlags(
			makeDestination({
				encryptionEnabled: true,
				encryptionKey: "0123456789abcdef-key",
			}),
			":crypt:web-server/backup.zip",
		);
		expect(flags).toContain("--s3-env-auth=true");
		expect(flags.some((f) => f.startsWith("--crypt-password="))).toBe(true);
	});
});

describe("destination router keyless IAM role support", () => {
	const baseFields = {
		name: "EC2 IAM Role Backup",
		provider: "AWS",
		bucket: "my-backups",
		region: "us-east-1",
		endpoint: "",
		additionalFlags: [],
	};

	it("allows creating a destination without accessKey and secretAccessKey", async () => {
		await caller.create(baseFields);
		expect(mocks.createDestination).toHaveBeenCalledWith(
			expect.objectContaining({
				accessKey: "",
				secretAccessKey: "",
				provider: "AWS",
				bucket: "my-backups",
			}),
			"org-a",
		);
	});

	it("rejects creating a destination with only one key provided", async () => {
		await expect(
			caller.create({ ...baseFields, accessKey: "AKIAEXAMPLE" }),
		).rejects.toMatchObject({ code: "BAD_REQUEST" });
		await expect(
			caller.create({ ...baseFields, secretAccessKey: "SECRETEXAMPLE" }),
		).rejects.toMatchObject({ code: "BAD_REQUEST" });
		expect(mocks.createDestination).not.toHaveBeenCalled();
	});

	it("allows updating a destination to remove static keys and use IAM role", async () => {
		mocks.findDestinationById.mockResolvedValue(
			makeDestination({
				accessKey: "AKIAOLD",
				secretAccessKey: "SECRETOLD",
			}),
		);
		await caller.update({
			...baseFields,
			destinationId: "dest-1",
			accessKey: "",
			secretAccessKey: "",
		});
		expect(mocks.updateDestinationById).toHaveBeenCalledWith(
			"dest-1",
			expect.objectContaining({
				accessKey: "",
				secretAccessKey: "",
			}),
		);
	});

	it("tests connection with --s3-env-auth=true when no keys are provided", async () => {
		await caller.testConnection(baseFields);
		expect(mocks.execAsync).toHaveBeenCalledTimes(1);
		const [command] = mocks.execAsync.mock.calls[0] ?? [];
		expect(command).toContain("--s3-provider=AWS");
		expect(command).toContain("--s3-env-auth=true");
		expect(command).toContain("--s3-region=us-east-1");
		expect(command).not.toContain("--s3-access-key-id");
		expect(command).not.toContain("--s3-secret-access-key");
		expect(command).not.toContain("--s3-endpoint");
	});

	it("tests connection with static credentials when keys are provided", async () => {
		await caller.testConnection({
			...baseFields,
			accessKey: "AKIAEXAMPLE",
			secretAccessKey: "SECRETEXAMPLE",
			endpoint: "https://s3.us-east-1.amazonaws.com",
		});
		expect(mocks.execAsync).toHaveBeenCalledTimes(1);
		const [command] = mocks.execAsync.mock.calls[0] ?? [];
		expect(command).toContain("--s3-access-key-id=AKIAEXAMPLE");
		expect(command).toContain("--s3-secret-access-key=SECRETEXAMPLE");
		expect(command).not.toContain("--s3-env-auth=true");
	});
});
