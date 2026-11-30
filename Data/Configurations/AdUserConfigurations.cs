using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using WsSeguUta.AuthSystem.API.Models.Entities;

namespace WsSeguUta.AuthSystem.API.Data.Configurations;

public class AdUserConfiguration : IEntityTypeConfiguration<AdUser>
{
    public void Configure(EntityTypeBuilder<AdUser> b)
    {
        b.ToTable("tbl_AdUsers", "auth");
        b.HasKey(x => x.ObjectGuid);
        b.Property(x => x.SamAccountName).HasMaxLength(64);
        b.Property(x => x.UserPrincipalName).HasMaxLength(320);
        b.Property(x => x.Mail).HasMaxLength(320);
        b.Property(x => x.EmployeeIdNumber).HasMaxLength(32);
        b.Property(x => x.DisplayName).HasMaxLength(256);
        b.Property(x => x.GivenName).HasMaxLength(128);
        b.Property(x => x.Surname).HasMaxLength(128);
        b.Property(x => x.Title).HasMaxLength(256);
        b.Property(x => x.Department).HasMaxLength(256);
        b.Property(x => x.DistinguishedName).HasMaxLength(1000).IsRequired();
        b.Property(x => x.OrganizationalUnit).HasMaxLength(1000);
        b.Property(x => x.AccountType).HasMaxLength(16).IsUnicode(false).IsRequired();
        b.Property(x => x.RowHash).HasMaxLength(64).IsUnicode(false).IsFixedLength().IsRequired();
    }
}

public class AdSyncRunConfiguration : IEntityTypeConfiguration<AdSyncRun>
{
    public void Configure(EntityTypeBuilder<AdSyncRun> b)
    {
        b.ToTable("tbl_AdSyncRuns", "auth");
        b.HasKey(x => x.Id);
        b.Property(x => x.Mode).HasMaxLength(16).IsUnicode(false).IsRequired();
        b.Property(x => x.Status).HasMaxLength(16).IsUnicode(false).IsRequired();
        b.Property(x => x.TriggeredBy).HasMaxLength(320);
        b.Property(x => x.ErrorMessage).HasMaxLength(1000);
    }
}
